import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import time
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import urlopen

import pytest

from proofmesh import client_setup, device_auth
from suite_helpers import mock_service
from test_v02_ops import team_server
from test_v23_invites_and_hot_tokens import request


@pytest.fixture
def github(monkeypatch):
    monkeypatch.setenv("PROOFMESH_GITHUB_CLIENT_ID", "test-client")
    monkeypatch.setenv("PROOFMESH_GITHUB_CLIENT_SECRET", "fixture")
    monkeypatch.setenv("PROOFMESH_ORIGIN", "https://team.example")
    def provider(url, *, form=None, token=None):
        if url.endswith("/device/code"):
            assert form == {"client_id": "test-client"}
            return dict(user_code="ABCD-1234", device_code="fixture-device", interval=1, expires_in=900)
        if url.endswith("/access_token"):
            assert form["grant_type"] == "urn:ietf:params:oauth:grant-type:device_code"
            assert form["device_code"] == "fixture-device" and form["client_id"] == "test-client"
            return {"access_token": "fixture-github-token"}
        assert url == "https://api.github.com/user" and token == "fixture-github-token"
        return {"id": 101, "login": "demo"}
    monkeypatch.setattr(device_auth, "github_request", provider)


def test_device_enrollment_roles_rotation_and_revocation(tmp_path, github):
    from proofmesh.invites import digest
    with mock_service(tmp_path/"db") as svc, team_server(svc) as host:
        def post(path, data, auth=None):
            return request(host, "/auth/github/" + path, data, auth)
        def login():
            assert post("device/start", {})[1]["user_code"] == "ABCD-1234"
            return post("device/poll", {"device_code": "fixture-device"})[1]["setup_token"]
        enroll = login()
        assert request(host, "/api/health", token=enroll)[0] == 401
        invite = svc.create_invite()["code"]
        assert post("account", dict(member_id="worker", code=invite, roles=["prover"]), enroll)[0] == 200
        def activate(role, bearer=enroll):
            return post("device/activate", {"role": role, "name": "laptop"}, bearer)
        assert activate("admin")[0] == activate("planner")[0] == 403
        status, device = activate("prover")
        assert status == 201
        old = device["token"]
        assert request(host, "/api/health", token=old)[1]["member_id"] == "worker"
        assert activate("prover")[0] == 403
        assert post("account", {}, old)[0] == 403
        assert request(host, "/api/admin/overview", token=old)[0] == 403
        slot = request(host, "/api/me/agents/attach", {"slot": 1}, old)[1]["token"]
        assert request(host, "/api/me/agents/heartbeat", {}, slot)[0] == 200
        replacement = activate("prover", login())[1]["token"]
        assert request(host, "/api/me/agents/heartbeat", {}, slot)[0] == 401
        assert request(host, "/api/health", token=old)[0] == 401
        web = "pm_web_" + "x"*43
        with svc.db.transaction() as conn:
            conn.execute("INSERT INTO github_sessions VALUES (?,?,?,?)",(digest(web),101,"demo",9999999999))
        devices = post("account", {}, web)[1]["devices"]
        assert len(devices) == 1 and devices[0]["name"] == "laptop"
        assert post("account", {"revoke_device": devices[0]["id"]}, web)[0] == 200
        assert request(host, "/api/health", token=replacement)[0] == 401
        with svc.db.transaction(write=False) as conn:
            dump = "\n".join(conn.iterdump())
        assert old not in dump and replacement not in dump and "fixture-github-token" not in dump


def test_wizard_device_poll_backoff(monkeypatch):
    class Host:
        def __init__(self, url, token): self.token = token
        def request(self, path, data=None):
            if path.endswith("/start"):
                return dict(device_code="device", user_code="code", expires_in=900, interval=5)
            return next(replies)
    replies = iter([dict(status="authorization_pending"), dict(status="slow_down"),
                    dict(status="approved", setup_token="fixture", device_token_version=1)])
    delays = []
    monkeypatch.setattr(client_setup, "Connection", Host)
    monkeypatch.setattr(client_setup.time, "sleep", delays.append)
    assert client_setup.device_login("https://host").token == "fixture"
    assert delays == [5,5,10]


def test_setup_diagnostics_accept_auth_required_health_and_explain_oauth_failure(monkeypatch, capsys):
    class Host:
        def __init__(self, url, token):
            self.path = None

        def request(self, path, data=None):
            self.path = path
            if path == "/api/health":
                raise HTTPError("https://host/api/health", 401, "Unauthorized", None,
                                io.BytesIO(b'{"error":"bearer token required"}'))
            raise HTTPError("https://host/auth/github/device/start", 503, "Unavailable", None,
                            io.BytesIO(b'{"error":"GitHub device authorization unavailable"}'))

    monkeypatch.setattr(client_setup, "Connection", Host)
    client_setup.check_host("https://host")
    with pytest.raises(ValueError, match="OAuth App 的 Client ID") as raised:
        client_setup.device_login("https://host")
    output = capsys.readouterr().out
    assert "[诊断 1/4] Host 服务连通性" in output
    assert "[诊断 2/4] GitHub OAuth 凭据" in output
    assert "HTTP 401" in output
    assert "HTTP 503" in str(raised.value)


def test_native_lean_probe_prefers_pinned_elan_and_reports_fallback(tmp_path, monkeypatch, capsys):
    from pathlib import Path

    home = tmp_path / "home"
    project = tmp_path / "project"
    project.mkdir()
    (project / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n")
    elan = home / ".elan/toolchains/leanprover--lean4---v4.36.0/bin"
    old = tmp_path / "old-bin"
    discovered = tmp_path / "discovered-bin"
    for directory in (elan, old, discovered):
        directory.mkdir(parents=True)
        if directory != elan:
            lake = directory / "lake"
            lake.write_text("#!/bin/sh\nexit 0\n")
            lake.chmod(0o755)

    attempted = []
    def build(_source, *, lean_bin, project_dir, memory, pids_limit, timeout, lake_args):
        attempted.append(Path(lean_bin))
        return ["probe", str(lean_bin)]

    def run(command, **kwargs):
        failed = Path(command[1]) == old
        return subprocess.CompletedProcess(command, 124 if failed else 0, "", "stale toolchain timed out" if failed else "")

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.delenv("PROOFMESH_LEAN_BIN", raising=False)
    monkeypatch.setattr(client_setup.shutil, "which", lambda name: "/usr/bin/bwrap" if name == "bwrap" else None)
    monkeypatch.setattr(client_setup, "load_verifier_config", lambda: {"lean_bin": str(old)})
    monkeypatch.setattr(client_setup, "discover_local_verifier_env", lambda: {"lean_bin": str(discovered)})
    monkeypatch.setattr("proofmesh.verifier.build_l1_bwrap_command", build)
    monkeypatch.setattr(client_setup.subprocess, "run", run)

    assert client_setup.native_lean_bin(project) == str(discovered)
    assert attempted == [old, discovered]
    output = capsys.readouterr().out
    assert f"Elan 4.36.0：{elan}" in output
    assert f"旧 verifier.json：{old}" in output
    assert "沙箱内 25 秒超时（rc=124）" in output
    assert "已跳过失败的候选并自动回退" in output


def test_native_lean_probe_allows_manual_toolchain_directory(tmp_path, monkeypatch, capsys):
    from pathlib import Path

    home = tmp_path / "home"
    project = tmp_path / "project"
    project.mkdir()
    (project / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n")
    manual = tmp_path / "manual-bin"

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.delenv("PROOFMESH_LEAN_BIN", raising=False)
    monkeypatch.setattr(client_setup.shutil, "which", lambda name: "/usr/bin/bwrap" if name == "bwrap" else None)
    monkeypatch.setattr(client_setup, "load_verifier_config", lambda: {})
    monkeypatch.setattr(client_setup, "discover_local_verifier_env", lambda: {"lean_bin": None})
    monkeypatch.setattr(client_setup, "find_lake_in_dir", lambda path: str(Path(path) / "lake") if path == manual else None)
    monkeypatch.setattr("proofmesh.verifier.build_l1_bwrap_command", lambda *args, **kwargs: ["probe"])
    monkeypatch.setattr(client_setup.subprocess, "run", lambda command, **kwargs: subprocess.CompletedProcess(command, 0))
    answers = iter([str(tmp_path / "missing-bin"), str(manual)])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))

    assert client_setup._native_lean_bin(project, interactive=True) == str(manual)
    output = capsys.readouterr().out
    assert "本机 Lean 沙箱候选失败汇总" in output
    assert "手动指定" in output and "通过" in output


def test_host_serves_platform_installers_and_launchable_archive(tmp_path, github):
    with mock_service(tmp_path/"db") as svc, team_server(svc) as host:
        for route in ("/join", "/join/form", "/", "/live", "/status", "/admin"):
            with urlopen(host + route) as response:
                page = response.read().decode()
            assert "curl -fsSL https://team.example/install.sh | sh" in page
            assert "irm https://team.example/install.ps1 | iex" in page
        for name in ("install.sh", "install.ps1"):
            with urlopen(host+"/"+name) as r:
                script = r.read().decode()
            assert "https://team.example" in script and "__ORIGIN__" not in script
            (tmp_path/name).write_text(script, encoding="utf-8")
        with urlopen(host+"/client.pyz") as r:
            (tmp_path/"client.pyz").write_bytes(r.read())
        with urlopen(host+"/client.pyz.sha256") as r:
            digest = r.read().decode().strip()
    assert digest == hashlib.sha256((tmp_path/"client.pyz").read_bytes()).hexdigest()
    subprocess.run([sys.executable, "-I", str(tmp_path/"client.pyz"), "--help"], check=True)
    if shutil.which("sh"):
        subprocess.run(["sh", "-n", str(tmp_path/"install.sh")], check=True)
    for shell in filter(None, (shutil.which("pwsh"), shutil.which("powershell.exe"))):
        subprocess.run([shell, "-NoProfile", "-Command",
                        "$e=$null;[void][Management.Automation.Language.Parser]::ParseFile($env:PM_SCRIPT,[ref]$null,[ref]$e);exit $e.Count"],
                       env=dict(os.environ, PM_SCRIPT=str(tmp_path/"install.ps1")), check=True)

@pytest.mark.skipif(os.name != "nt", reason="Windows current-user DPAPI")
def test_windows_credential_protection():
    token = "pm_device_" + "x" * 43
    encrypted = client_setup.protect(token)
    assert encrypted and token not in encrypted
    assert client_setup.unprotect(encrypted) == token


def test_rotation_recovers_from_local_write_and_activation_response_failure(tmp_path, github, monkeypatch):
    from proofmesh.provider import Connection

    with mock_service(tmp_path/"db") as svc, team_server(svc) as host:
        def login():
            result = Connection(host, None).request("/auth/github/device/poll", {"device_code": "fixture-device"})
            return Connection(host, result["setup_token"])

        setup = login()
        setup.request("/auth/github/account", dict(member_id="worker", code=svc.create_invite()["code"], roles=["prover"]))
        config = dict(host=host, name="laptop", member="worker", role="prover", store="file")
        profile = tmp_path / "profile.json"
        def activate(previous, connection):
            profile = client_setup.Profile(tmp_path, config.copy(), previous)
            return client_setup.activate_profiles([profile], connection)["prover"]

        old = activate({}, setup)
        previous = json.loads(profile.read_text())
        setup = login()
        def failed_write(*args):
            raise OSError("disk full")
        with monkeypatch.context() as patch:
            patch.setattr(client_setup, "atomic_write", failed_write)
            with pytest.raises(OSError, match="disk full"):
                activate(previous, setup)
        assert json.loads(profile.read_text()) == previous
        assert Connection(host, old).request("/api/health")["member_id"] == "worker"

        class LostResponse:
            token = setup.token
            def request(self, path, data):
                setup.request(path, data)
                raise ConnectionError("response lost")

        with pytest.raises(ConnectionError, match="response lost"):
            activate(previous, LostResponse())
        client_setup.recover_rotation(tmp_path)
        replacement = json.loads(profile.read_text())["credential"]
        assert replacement != old
        assert Connection(host, replacement).request("/api/health")["member_id"] == "worker"
        assert request(host, "/api/health", token=old)[0] == 401


# The installer's platform branches: Linux and Windows run the background
# Prover when a native CLI is available, macOS registers the interactive MCP
# roles only, and a Windows .cmd wrapper has no native provider either.
WIZARD_PLATFORMS = {
    "posix-linux": ("posix", "linux", "/usr/bin/codex", True),
    "windows-exe": ("nt", "win32", r"C:\Users\worker\bin\codex.exe", True),
    "windows-cmd": ("nt", "win32", r"C:\Users\worker\bin\codex.cmd", False),
    "macos": ("posix", "darwin", "/usr/bin/codex", False),
}


@pytest.mark.parametrize("platform", WIZARD_PLATFORMS, ids=list(WIZARD_PLATFORMS))
def test_wizard_multi_role_enrolls_once(tmp_path, github, monkeypatch, platform):
    from proofmesh.agent_discovery import Agent
    from proofmesh.clients import find
    from proofmesh.provider import Connection

    system_name, system_platform, exe, background_prover = WIZARD_PLATFORMS[platform]
    # Simulate each installer's platform checks without changing pathlib or the
    # server, so every branch runs on every CI host.
    monkeypatch.setattr(client_setup, "os", SimpleNamespace(**(vars(os) | {"name": system_name})))
    monkeypatch.setattr(client_setup, "sys", SimpleNamespace(**(vars(sys) | {"platform": system_platform})))
    # The simulated platform decides which locking primitive the installer uses.
    monkeypatch.setattr(client_setup, "installation_lock", lambda directory: nullcontext())

    with mock_service(tmp_path/"db") as svc, team_server(svc) as host:
        setup = Connection(host, Connection(host, None).request(
            "/auth/github/device/poll", {"device_code": "fixture-device"})["setup_token"])
        setup.request("/auth/github/account", dict(member_id="worker", code=svc.create_invite(role="planner")["code"],
                                                  roles=["planner"]))
        codex = Agent(find("codex"), exe, tmp_path / "codex.toml", exe)
        gemini = Agent(find("gemini-cli"), "/usr/bin/gemini", tmp_path / "gemini.json")
        monkeypatch.setattr(client_setup, "discover", lambda: [codex, gemini])
        monkeypatch.setattr(client_setup.sys.stdin, "isatty", lambda: True)
        prepared = {}

        def prepare(host, account, role, *, agents, providers, automatic):
            directory = tmp_path / role
            directory.mkdir()
            prepared[role] = agents
            config = client_setup.settings(role, agents=agents, providers=providers)
            config.update(name="laptop", host=host, store="file")
            return client_setup.Profile(directory, config, {})

        monkeypatch.setattr(client_setup, "device_login", lambda url: setup)
        monkeypatch.setattr(client_setup, "prepare_profile", prepare)
        monkeypatch.setattr(client_setup, "install_runtime", lambda directory: None)
        registered = []
        monkeypatch.setattr(client_setup, "register", lambda directory, config: registered.append(config["role"]))
        answers = ["9", "1,3", "1，2 1", ""]
        if background_prover:
            answers.extend(["", "fixture-model", ""])
        answers = iter([*answers, "y"])
        monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
        client_setup.install(host)

        planner_agents = [codex, gemini]
        if background_prover:
            assert prepared == {"prover": None, "planner": planner_agents}
            assert registered == ["prover", "planner"]
        else:
            assert prepared == {"planner": planner_agents, "interactive_prover": planner_agents}
            assert registered == ["planner", "prover"]
        for selected_role, service_role in zip(prepared, registered, strict=True):
            profile = json.loads((tmp_path / selected_role / "profile.json").read_text(encoding="utf-8"))
            assert profile["role"] == service_role
            assert profile.get("interactive", False) == (selected_role == "interactive_prover")
            health = Connection(host, profile["credential"]).request("/api/health")
            assert health["member_id"] == "worker" and health["role"] == service_role
        assert request(host, "/auth/github/account", {}, setup.token)[0] == 403


def test_headless_mcp_install_and_uninstall(tmp_path, github, monkeypatch, capsys):
    from proofmesh.agent_discovery import Agent
    from proofmesh.clients import find
    from proofmesh.provider import Connection

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    config_path = tmp_path / "claude_desktop_config.json"
    initial = '{"user-setting": "fixture-private-value"}'
    config_path.write_text(initial, encoding="utf-8")
    agent = Agent(find("claude-desktop"), str(config_path), config_path)
    monkeypatch.setattr(client_setup, "discover", lambda: [agent])
    monkeypatch.setattr(client_setup.sys, "stdin", io.StringIO())
    monkeypatch.setattr(client_setup, "install_runtime", lambda directory: None)
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("headless install prompted"))
    if os.name == "nt":
        monkeypatch.setattr(client_setup, "protect", lambda value: value)
        monkeypatch.setattr(client_setup, "unprotect", lambda value: value)
    with mock_service(tmp_path / "db") as svc, team_server(svc) as host:
        setup = Connection(host, Connection(host, None).request(
            "/auth/github/device/poll", {"device_code": "fixture-device"})["setup_token"])
        setup.request("/auth/github/account", dict(member_id="worker", code=svc.create_invite(role="planner")["code"],
                                                   roles=["planner"]))
        monkeypatch.setattr(client_setup, "device_login", lambda url: setup)
        assert not client_setup.install(host, yes=True, role="planner")
        profile = client_setup.profile_dir(host, "worker", "planner")
        registration = json.loads(config_path.read_text(encoding="utf-8"))
        entry = registration["mcpServers"]["proofmesh-" + profile.name]
        assert entry["args"] == ["-I", str(profile / "client.pyz"), "mcp", str(profile)]
        saved = json.loads((profile / "profile.json").read_text(encoding="utf-8"))
        token = client_setup.read_credential(profile, saved)
        assert token not in config_path.read_text(encoding="utf-8")
        log = capsys.readouterr().out
        assert token not in log and "fixture-private-value" not in log
        monkeypatch.setattr(client_setup, "device_login", lambda url: pytest.fail("undo contacted Host"))
        assert client_setup.install(host, uninstall=True) == 0
        assert config_path.read_text(encoding="utf-8") == initial

def test_uninstall_cleans_legacy_mcp_entries(tmp_path, monkeypatch):
    from proofmesh.agent_discovery import Agent
    from proofmesh.clients import find

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    profile = tmp_path / "profile"
    profile.mkdir()
    (profile / "profile.json").write_text('{"host":"http://127.0.0.1:1"}', encoding="utf-8")
    config_path = tmp_path / "claude.json"
    config_path.write_text(json.dumps({"mcpServers": {"proofmesh-old": {
        "command": "python", "args": ["-I", str(profile/"client.pyz"), "mcp", str(profile)]}},
        "other": {"keep": 1}}), encoding="utf-8")
    agent = Agent(find("claude-code"), str(config_path), config_path)
    monkeypatch.setattr(client_setup, "discover", lambda: [agent])
    assert client_setup.install("http://127.0.0.1:1", uninstall=True) == 0
    assert json.loads(config_path.read_text(encoding="utf-8")) == {"mcpServers": {}, "other": {"keep": 1}}


def test_uninstall_shared_file_keeps_other_host_journal_entry(tmp_path, monkeypatch):
    from proofmesh.agent_discovery import Agent
    from proofmesh.clients import find

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    mine = tmp_path / "profile-mine"
    other = tmp_path / "profile-other"
    for profile, host in ((mine, "http://127.0.0.1:1"), (other, "http://other.example")):
        profile.mkdir()
        (profile / "profile.json").write_text(json.dumps({"host": host}), encoding="utf-8")
    config_path = tmp_path / "claude.json"
    config_path.write_text(json.dumps({"mcpServers": {
        "proofmesh-mine": {"command": "python", "args": ["-I", str(mine/"client.pyz"), "mcp", str(mine)]},
        "proofmesh-other": {"command": "python", "args": ["-I", str(other/"client.pyz"), "mcp", str(other)]},
    }}), encoding="utf-8")
    root = client_setup.profile_root() / "agent-backups"
    backup_dir = root / "other-host"
    backup_dir.mkdir(parents=True)
    (backup_dir / "000000000001.json").write_text(json.dumps({
        "path": str(config_path), "name": "proofmesh-other"}), encoding="utf-8")
    agent = Agent(find("claude-code"), str(config_path), config_path)
    monkeypatch.setattr(client_setup, "discover", lambda: [agent])
    assert client_setup.install("http://127.0.0.1:1", uninstall=True) == 0
    assert json.loads(config_path.read_text(encoding="utf-8"))["mcpServers"].keys() == {"proofmesh-other"}


def test_uninstall_creates_lock_dir_without_journal(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(client_setup, "discover", lambda: [])
    root = client_setup.profile_root() / "agent-backups"
    assert not root.exists()
    assert client_setup.install("http://127.0.0.1:1", uninstall=True) == 0
    assert root.is_dir()


def test_uninstall_waits_for_install_lock_without_journal(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(client_setup, "discover", lambda: [])
    ready = tmp_path / "lock-ready"
    release = tmp_path / "lock-release"
    code = """
import pathlib, sys, time
from proofmesh.client_setup import installation_lock, profile_root
root = profile_root() / "agent-backups"
root.mkdir(parents=True, exist_ok=True)
ready = pathlib.Path(sys.argv[1])
release = pathlib.Path(sys.argv[2])
with installation_lock(root):
    ready.write_text("1", encoding="utf-8")
    while not release.exists():
        time.sleep(0.02)
"""
    repo_root = Path(client_setup.__file__).parent.parent
    env = dict(os.environ, XDG_DATA_HOME=str(tmp_path), LOCALAPPDATA=str(tmp_path),
               PYTHONPATH=str(repo_root))
    child = subprocess.Popen([sys.executable, "-c", code, str(ready), str(release)],
                             cwd=repo_root, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 10
        while not ready.exists():
            if child.poll() is not None or time.monotonic() > deadline:
                _, err = child.communicate(timeout=2)
                pytest.fail("lock holder failed: " + err.decode(errors="replace"))
            time.sleep(0.02)
        with pytest.raises(ValueError, match="另一个安装程序"):
            client_setup.install("http://127.0.0.1:1", uninstall=True)
    finally:
        release.write_text("1", encoding="utf-8")
        child.wait(timeout=10)


def test_version_flag_prints_package_version(monkeypatch, capsys):
    from proofmesh import __version__

    monkeypatch.setattr(sys, "argv", ["proofmesh-client", "--version"])
    with pytest.raises(SystemExit) as exit_info:
        client_setup.main()
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == __version__


def test_batch_rejects_ungranted_role_without_rotating_old_device(tmp_path, github):
    from proofmesh.provider import Connection
    with mock_service(tmp_path/"db") as svc, team_server(svc) as host:
        def login():
            return Connection(host, Connection(host, None).request(
                "/auth/github/device/poll", {"device_code": "fixture-device"})["setup_token"])
        setup = login()
        setup.request("/auth/github/account", dict(member_id="worker", code=svc.create_invite()["code"], roles=["prover"]))
        spec = dict(name="laptop", role="prover")
        old = setup.request("/auth/github/device/activate", spec)["token"]
        setup = login()
        status, _ = request(host, "/auth/github/device/activate", {"devices": [spec, dict(spec, role="planner")]}, setup.token)
        assert status == 403
        assert Connection(host, old).request("/api/health")["role"] == "prover"
        assert setup.request("/auth/github/device/activate", spec)["token"] != old


def test_lean_directory_index_and_fallback(tmp_path, monkeypatch):
    from pathlib import Path
    project = tmp_path / "work area" / "math"
    project.mkdir(parents=True)
    (project / "lean-toolchain").touch()
    (project / "lakefile.toml").touch()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setattr(client_setup, "discover_local_verifier_env", lambda: {"lean_project": None})
    monkeypatch.setattr(shutil, "which", lambda name: name if name == "plocate" else None)
    marker = os.fsencode(project / "lean-toolchain")
    def indexed(argv, **kwargs):
        assert argv[0] == "plocate" and "-0" in argv
        return subprocess.CompletedProcess(argv, 0, stdout=b"\0".join([marker,marker,os.fsencode(tmp_path/"gone"/"lean-toolchain")]))
    monkeypatch.setattr(subprocess, "run", indexed)
    assert client_setup.lean_projects() == [project]
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert client_setup.lean_projects() == [project]
    answers = iter(["2", str(tmp_path / "missing"), str(project)])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    assert client_setup.choose_lean_project() == project


@pytest.mark.parametrize("matched,answer,expected", [(["a"], None, "a"), (["a","b"], "2", "b"),
                                                     ([], "custom:local", "c")])
def test_choose_lean_image(tmp_path, monkeypatch, matched, answer, expected):
    (tmp_path / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n")
    ids = {k: "sha256:" + k*64 for k in "abc"}
    def listing(argv, **kwargs):
        assert argv[:3] == ["docker", "image", "ls"] and "--no-trunc" in argv
        return f"{ids['a']}\tfixture:first\n{ids['a']}\tfixture:alias\n{ids['b']}\t<none>:<none>\n"
    checked = []
    def probe(image, pin):
        assert pin == "leanprover/lean4:v4.36.0"
        checked.append(image)
        return image in [ids[k] for k in matched]
    def prompt(_):
        assert answer is not None, "a unique match should not prompt"
        return answer
    def manual(ref):
        assert ref == "custom:local"
        return ids["c"]
    monkeypatch.setattr(subprocess, "check_output", listing)
    monkeypatch.setattr(client_setup, "image_matches_toolchain", probe)
    monkeypatch.setattr(client_setup, "local_image_id", manual)
    monkeypatch.setattr("builtins.input", prompt)
    assert client_setup.choose_lean_image(tmp_path) == ids[expected]
    assert sorted(checked) == [ids["a"], ids["b"]]


@pytest.mark.skipif(not shutil.which("sh") or os.name == "nt", reason="POSIX shell probe")
def test_image_probe_checks_running_lean_and_custom_pin(tmp_path, monkeypatch):
    # Execute the exact probe shell against a local fixture Lake command.
    lake = tmp_path / "lake"
    lake.write_text('#!/bin/sh\n[ "$*" = "env lean --short-version" ] || exit 1\nprintf "%s\\n" "$FIXTURE_LEAN"\n')
    lake.chmod(0o755)
    (tmp_path/"lean-toolchain").write_text("leanprover/lean4:nightly-2026-11-30\n")
    run = subprocess.run
    def docker(argv, **kwargs):
        assert "--pull=never" in argv and argv[argv.index("--network")+1] == "none"
        assert "--read-only" in argv and "--mount" not in argv
        return run(argv[argv.index("sh"):], cwd=tmp_path, env={
            **os.environ, "PATH": str(tmp_path)+os.pathsep+os.defpath, "FIXTURE_LEAN": "4.36.0",
        }, **kwargs)
    monkeypatch.setattr(subprocess, "run", docker)
    probe = client_setup.image_matches_toolchain
    assert probe("fixture", "leanprover/lean4:v4.36.0")
    assert not probe("fixture", "leanprover/lean4:v4.35.0")
    assert probe("fixture", "leanprover/lean4:nightly-2026-11-30")
    assert not probe("fixture", "leanprover/lean4:nightly-2026-11-29")


def test_image_probe_timeout_cleans_up(monkeypatch):
    calls = []
    def run(argv, **kwargs):
        calls.append(argv)
        if argv[1] == "run":
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        return subprocess.CompletedProcess(argv, 0)
    monkeypatch.setattr(subprocess, "run", run)
    assert not client_setup.image_matches_toolchain("fixture", "v4.36.0")
    assert calls[1] == ["docker", "rm", "--force", calls[0][calls[0].index("--name")+1]]


@pytest.mark.parametrize("native", [True, False])
@pytest.mark.parametrize("shared", [True, False])
def test_verifier_profile_runtime(tmp_path, monkeypatch, native, shared):
    (tmp_path / "lean-toolchain").write_text("leanprover/lean4:v4.36.0")
    monkeypatch.setattr(client_setup, "lean_projects", lambda: [tmp_path])
    monkeypatch.setattr(client_setup, "load_verifier_config", lambda: {})
    monkeypatch.setattr(client_setup, "choose_lean_project", lambda: tmp_path)
    monkeypatch.setattr(client_setup, "native_lean_bin", lambda project: "/lean/bin" if native else None)
    if native:
        monkeypatch.setattr(client_setup.shutil, "which", lambda name: None)
    else:
        monkeypatch.setattr(client_setup.shutil, "which", lambda name: "/bin/docker")
        monkeypatch.setattr(client_setup.subprocess, "check_output", lambda *a, **kw: "linux")
        monkeypatch.setattr(client_setup, "choose_lean_image", lambda project, *, automatic: "local-image")
    config = client_setup.settings("trusted_verifier" if shared else "draft_verifier")
    if shared:
        config["worker_id"] = "named-worker"
    if not native:
        del config["sandbox"]  # Profiles saved by the Docker-only installer.
    config.update(name="device", host="https://example.org")
    (tmp_path / "profile.json").write_text(json.dumps(config))
    monkeypatch.setattr(client_setup, "read_credential", lambda *a: "test")
    monkeypatch.setenv("PROOFMESH_TOKEN", "")
    monkeypatch.setattr(client_setup, "cli_main", lambda args: args)
    args = client_setup.run(tmp_path, "run")
    assert ("--no-only-own" if shared else "--only-own") in args
    if shared:
        assert args[args.index("--worker-id") + 1] == "named-worker"
    assert args[args.index("--l1-sandbox") + 1] == ("bwrap" if native else "docker")
    flag, value = ("--lean-bin", "/lean/bin") if native else ("--l1-image", "local-image")
    assert args[args.index(flag) + 1] == value


@pytest.mark.parametrize("grant", ["admin", "trusted_verifier"])
def test_shared_device_claim_and_downgrade(tmp_path, github, grant):
    from proofmesh.provider import Connection
    from proofmesh.verifier_pool import RemoteVerifier

    with mock_service(tmp_path / "db") as svc:
        svc.verifier = RemoteVerifier(svc.db, "mock")
        with team_server(svc) as host:
            def setup():
                result = Connection(host, None).request("/auth/github/device/poll", {"device_code": "fixture-device"})
                return Connection(host, result["setup_token"])
            login = setup()
            login.request("/auth/github/account", dict(member_id="tester", code=svc.create_invite()["code"],
                                                      roles=["prover"]))
            spec = dict(name="local-device", role="trusted_verifier")
            route = "/auth/github/device/activate"
            assert request(host, route, spec, login.token)[0] == 403
            with svc.db.transaction() as conn:
                conn.execute("UPDATE github_members SET roles=? WHERE member_id='tester'", (json.dumps([grant]),))
                conn.execute("""INSERT INTO verification_jobs(job_id,kind,backend,source,created_at,trust_tier,
                    preferred_member_id) VALUES('team-job','L1','mock','example',0,'DRAFT','another-member')""")
            token = login.request(route, spec)["token"]
            assert request(host, "/api/admin/overview", token=token)[0] == 403
            worker = dict(worker_id="named-worker", backend="mock")
            assert request(host, "/api/verifiers/heartbeat", dict(**worker, capabilities={"only_own": False}), token)[0] == 200
            status, data = request(host, "/api/verifiers/jobs/claim", dict(**worker, only_own=False), token)
            assert status == 200 and data["job"]["job_id"] == "team-job"
            setup().request(route, dict(spec, role="draft_verifier"))
            assert request(host, "/api/health", token=token)[0] == 401


def test_verifier_auto_skips_unusable_project(tmp_path, monkeypatch):
    first, second = tmp_path / "one", tmp_path / "two"
    monkeypatch.setattr(client_setup, "lean_projects", lambda: [first, second])
    monkeypatch.setattr(client_setup, "load_verifier_config", lambda: {})
    monkeypatch.setattr(client_setup, "native_lean_bin", lambda p: "/lean/bin" if p == second else None)
    assert client_setup.verifier_environment() == dict(project=str(second), lean_bin="/lean/bin", sandbox="bwrap")


def test_migration_keeps_member_worker_history(tmp_path, github, monkeypatch):
    from proofmesh.provider import Connection
    from proofmesh.verifier_pool import RemoteVerifier

    with mock_service(tmp_path / "db") as svc:
        pool = svc.verifier = RemoteVerifier(svc.db, "mock")
        for owner in ("tester", "peer"):
            pool.record_heartbeat(owner + "-node", member_id=owner, trusted=True, backend="mock")
        with svc.db.transaction() as conn:
            conn.execute("UPDATE verifier_workers SET jobs_completed=154,jobs_failed=2 WHERE member_id='tester'")
            conn.execute("INSERT INTO verifier_worker_owners(worker_id,member_id) VALUES('archived-node','tester')")
        with team_server(svc) as host:
            result = Connection(host, None).request("/auth/github/device/poll", {"device_code": "fixture-device"})
            login = Connection(host, result["setup_token"])
            account = login.request("/auth/github/account", dict(member_id="tester",
                                    code=svc.create_invite()["code"], roles=["verifier"]))
            history = account["verifier_history"]
            assert [w["worker_id"] for w in history] == ["tester-node", "archived-node"]
            assert history[0]["jobs_completed"] == 154 and history[0]["online"]
            assert history[1]["last_heartbeat_at"] is None
            monkeypatch.setattr("builtins.input", lambda _: "tester-node")
            node = client_setup.choose_worker_id(history, {}, "new-machine")
            assert node == "tester-node"
            spec = dict(role="draft_verifier", name="new-machine")
            token = login.request("/auth/github/device/activate", spec)["token"]
            Connection(host, token).request("/api/verifiers/heartbeat", dict(worker_id=node, backend="mock"))
            worker = next(w for w in pool.pool_status()["workers"] if w["worker_id"] == node)
            assert (worker["member_id"], worker["jobs_completed"], worker["jobs_failed"]) == ("tester", 154, 2)
            assert not worker["trusted"]


def test_history_picker_preserves_legacy_default_and_allows_new_name(monkeypatch):
    previous = {"name": "legacy-device"}
    monkeypatch.setattr("builtins.input", lambda _: "")
    expected = "device-" + client_setup.hashlib.sha256(b"legacy-device").hexdigest()[:24]
    assert client_setup.choose_worker_id([], previous, "legacy-device") == expected
    answers = iter(["invalid worker", "fresh-worker"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert client_setup.choose_worker_id([], previous, "legacy-device") == "fresh-worker"


def test_legacy_profile_without_name_falls_back_to_the_device_name(monkeypatch):
    # prepare_profile() derives the same field with previous.get("name") or <generated>, so a
    # stored profile without it is a supported shape; the picker must fall back, not raise.
    previous = {"host": "https://example.invalid", "role": "draft_verifier"}
    monkeypatch.setattr("builtins.input", lambda _: "")
    node = client_setup.choose_worker_id([], previous, "legacy-device")
    assert node == "legacy-device"
    assert client_setup.WORKER.fullmatch(node)


def test_self_hosted_github_host_client_selection_and_invite_copy(tmp_path, github):
    from proofmesh import github_view

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is required to execute the invite builder")
    assert "flex-wrap:wrap" in github_view.ACCOUNT
    assert "#username{" in github_view.ACCOUNT and "overflow-wrap:anywhere" in github_view.ACCOUNT
    assert "#login{" in github_view.ACCOUNT and "overflow-wrap:anywhere" in github_view.ACCOUNT
    with mock_service(tmp_path / "db") as svc, team_server(svc) as host:
        with urlopen(host + "/join/form") as response:
            page = response.read().decode("utf-8")
    assert 'id="copy-invite-code"' in page and 'id="join-command-section"' in page
    assert 'const installerOrigin = "https://team.example";' in page
    clients_line = next(line for line in page.splitlines() if line.startswith("const PM_CLIENTS = "))
    origin_line = next(line for line in page.splitlines() if line.startswith("const installerOrigin = "))
    build_src = page[page.index("function shellQuote("):page.index("let authEpoch = 0;")]
    sync_src = page[page.index("function syncInviteCodeButton("):page.index("function clearRedemption(")]
    probe = tmp_path / "github_invite_probe.cjs"
    probe.write_text(
        "const assert = require('node:assert/strict');\n"
        "let PM_METACOGNITION = false;\n"
        "const hostBase = 'https://team.example';\n"
        "let platform = 'Linux x86_64';\n"
        "Object.defineProperty(globalThis, 'navigator', {configurable: true, value: {get platform() { return platform; }}});\n"
        "const nodes = {};\n"
        "const make = (init = {}) => Object.assign({value: '', textContent: '', checked: false, hidden: false, disabled: false}, init);\n"
        "const el = id => (nodes[id] ||= make());\n"
        "const copyButtons = {};\n"
        "globalThis.document = {\n"
        "  querySelector(sel) {\n"
        "    const m = sel.match(/^\\[data-copy=\"([^\"]+)\"\\]$/);\n"
        "    return m ? (copyButtons[m[1]] ||= make()) : null;\n"
        "  }\n"
        "};\n"
        + clients_line + "\n"
        + origin_line + "\n"
        "el('install-linux').textContent = 'curl -fsSL https://team.example/install.sh | sh';\n"
        "el('install-windows').textContent = 'irm https://team.example/install.ps1 | iex';\n"
        "el('join-prompt').textContent = 'ProofMesh Host：https://team.example\\ncurl -fsSL https://team.example/install.sh | sh';\n"
        "el('invite-url').value = installerOrigin;\n"
        "el('invite-role').value = 'prover';\n"
        "el('invite-client').value = 'codex';\n"
        "el('invite-member').value = 'alice';\n"
        "el('invite-model').value = 'gpt-6.2-astra';\n"
        "el('worker-credential').value = 'static';\n"
        "el('attach-slot').value = '1';\n"
        + build_src + "\n"
        + sync_src + "\n"
        "buildInvite();\n"
        "assert.equal(el('attach-field').hidden, true);\n"
        "assert.equal(el('join-command-section').hidden, true);\n"
        "assert.equal(el('windows-command-section').hidden, true);\n"
        "assert.equal(el('client-config-section').hidden, true);\n"
        "assert.equal(el('manual-token-note').hidden, true);\n"
        "assert.equal(el('provide-command').textContent, 'curl -fsSL https://team.example/install.sh | sh');\n"
        "assert(el('agent-prompt').textContent.includes('使用向导注册的 MCP'));\n"
        "platform = 'Win32';\n"
        "buildInvite();\n"
        "assert.equal(el('provide-command').textContent, 'irm https://team.example/install.ps1 | iex');\n"
        "platform = 'Linux x86_64';\n"
        "el('invite-client').value = 'cursor';\n"
        "buildInvite();\n"
        "assert.equal(el('attach-field').hidden, false);\n"
        "assert.equal(el('join-command-section').hidden, false);\n"
        "assert.equal(el('windows-command-section').hidden, false);\n"
        "assert.equal(el('client-config-section').hidden, false);\n"
        "assert.equal(el('manual-token-note').hidden, false);\n"
        "assert.equal(el('provide-command').textContent, 'proofmesh-mcp-stdio --url https://team.example/mcp --agent-slot 1');\n"
        "assert(el('client-config').textContent.includes('proofmesh-mcp-stdio'));\n"
        "assert(el('client-config').textContent.includes('https://team.example/mcp'));\n"
        "assert(el('client-config-path').textContent.includes('.cursor/mcp.json'));\n"
        "assert(el('join-command').textContent.includes('pip install'));\n"
        "assert(el('windows-command').textContent.startsWith('python -m pip install'));\n"
        "assert(!el('agent-prompt').textContent.includes('使用向导注册的 MCP'));\n"
        "assert(el('agent-prompt').textContent.includes('PROOFMESH_TOKEN'));\n"
        "el('attach-slot').value = '2';\n"
        "buildInvite();\n"
        "assert.equal(el('provide-command').textContent, 'proofmesh-mcp-stdio --url https://team.example/mcp --agent-slot 2');\n"
        "el('invite-role').value = 'prover+verifier';\n"
        "buildInvite();\n"
        "assert.equal(el('own-field').hidden, true);\n"
        "assert.equal(el('worker-credential-field').hidden, true);\n"
        "assert(el('join-command').textContent.includes('curl -fsSL https://team.example/install.sh | sh'));\n"
        "assert(el('agent-prompt').textContent.includes('install.sh'));\n"
        "el('invite-role').value = 'prover';\n"
        "el('invite-client').value = 'continue';\n"
        "buildInvite();\n"
        "assert.equal(el('attach-field').hidden, false);\n"
        "assert.equal(el('client-config-section').hidden, false);\n"
        "assert.equal(el('windows-command-section').hidden, true);\n"
        "assert(el('client-config').textContent.includes('https://team.example/mcp'));\n"
        "el('invite-client').value = 'step-code';\n"
        "buildInvite();\n"
        "assert.equal(el('attach-field').hidden, false);\n"
        "assert.equal(el('client-config-section').hidden, true);\n"
        "assert.equal(el('join-command-section').hidden, false);\n"
        "assert.equal(el('windows-command-section').hidden, false);\n"
        "assert(el('join-command').textContent.includes('step mcp add'));\n"
        "el('invite-client').value = 'claude-code';\n"
        "buildInvite();\n"
        "assert.equal(el('attach-field').hidden, true);\n"
        "assert.equal(el('join-command-section').hidden, true);\n"
        "assert.equal(el('windows-command-section').hidden, true);\n"
        "assert.equal(el('client-config-section').hidden, true);\n"
        "assert.equal(el('client-config').textContent, '');\n"
        "assert.equal(copyButtons['client-config'].disabled, true);\n"
        "assert.equal(el('provide-command').textContent, 'curl -fsSL https://team.example/install.sh | sh');\n"
        "el('invite-client').value = 'cursor';\n"
        "el('invite-role').value = 'verifier';\n"
        "buildInvite();\n"
        "assert.equal(el('attach-field').hidden, true);\n"
        "assert.equal(el('client-config-section').hidden, true);\n"
        "syncInviteCodeButton();\n"
        "assert.equal(el('copy-invite-code').hidden, true);\n"
        "el('redeem-code').value = 'pmi_test_code';\n"
        "syncInviteCodeButton();\n"
        "assert.equal(el('copy-invite-code').hidden, false);\n"
        "assert.equal(el('invite-code-hint').hidden, false);\n"
        "el('redeem-code').value = '';\n"
        "syncInviteCodeButton();\n"
        "assert.equal(el('copy-invite-code').hidden, true);\n",
        encoding="utf-8",
    )
    run = subprocess.run([node, str(probe)], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr

