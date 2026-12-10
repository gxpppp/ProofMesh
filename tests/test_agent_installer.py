import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import tomllib

import pytest

from proofmesh import agent_config, client_setup
from proofmesh.agent_discovery import discover
from proofmesh.client_download import archive, installer, sha256
from proofmesh.clients import CLIENTS


@pytest.fixture
def layout(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    paths = {
        "HOME": home, "USERPROFILE": home, "APPDATA": home / "Roaming",
        "LOCALAPPDATA": home / "Local", "XDG_CONFIG_HOME": home / "xdg-config",
        "XDG_DATA_HOME": home / "xdg-data", "PATH": home / "bin",
    }
    for key, value in paths.items():
        monkeypatch.setenv(key, str(value))
    for key in ("CODEX_HOME", "CLAUDE_CONFIG_DIR", "COPILOT_HOME", "HERMES_HOME", "MIMOCODE_HOME"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_DATA_DIRS", str(tmp_path / "system"))
    return home, tmp_path / "system"


def fixture_file(path, content=b"{}", mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(mode)
    return path


def system_tool(name):
    """Locate a POSIX tool without assuming where the system keeps it."""
    for directory in ("/usr/bin", "/bin", "/usr/local/bin"):
        candidate = Path(directory) / name
        if candidate.exists():
            return candidate
    pytest.skip(f"{name} is unavailable on this platform")


def scan(layout, platform="linux"):
    home, system = layout
    return {agent.client.id: agent for agent in discover(home=home, platform=platform, system=system)}


def test_linux_wsl_uses_distro_paths_and_standard_cli_locations(layout, monkeypatch):
    home, _ = layout
    monkeypatch.setenv("WSL_DISTRO_NAME", "ProofMesh Fixture")
    override = home / "isolated Claude"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(override))
    claude = fixture_file(home / ".local/bin/claude", b"not run", mode=0o700)
    desktop = fixture_file(home / "xdg-data/applications/claude-desktop.desktop")
    json_path = fixture_file(home / "xdg-config/zed/settings.json")
    codex_home = home / "custom-codex"
    monkeypatch.setenv("CODEX_HOME", str(codex_home))
    codex = fixture_file(codex_home / "packages/standalone/current/bin/codex", b"not run", mode=0o700)
    roo = home / ".vscode-server/extensions/rooveterinaryinc.roo-cline-1.0.0"
    roo.mkdir(parents=True)
    fixture_file(home / ".gemini/credentials.json")
    fixture_file(Path(".mcp.json"))  # Shared by two adapters, identifies neither.
    agents = scan(layout)
    assert set(agents) == {client.id for client in CLIENTS}
    assert agents["claude-code"].executable == str(claude)
    assert agents["claude-code"].target == override / ".claude.json"
    assert agents["claude-desktop"].evidence == str(desktop)
    assert agents["claude-desktop"].target == home / "xdg-config/Claude/claude_desktop_config.json"
    assert agents["zed"].evidence == str(json_path)
    assert agents["roo-code"].evidence == str(roo) and not agents["roo-code"].can_merge
    assert agents["codex"].executable == str(codex)
    assert agents["codex"].target == codex_home / "config.toml"
    assert not any(agents[key].evidence for key in ("gemini-cli", "visual-studio", "minimax-code"))


def test_macos_detects_system_and_user_application_bundles(layout):
    home, system = layout
    claude = system / "Applications/Claude.app"
    cursor = home / "Applications/Cursor.app"
    for app in (claude, cursor):
        app.mkdir(parents=True)
    jan = fixture_file(home / "Library/Application Support/Jan/data/mcp_config.json")
    agents = scan(layout, "darwin")
    assert agents["claude-desktop"].evidence == str(claude)
    assert agents["claude-desktop"].target == home / "Library/Application Support/Claude/claude_desktop_config.json"
    assert agents["cursor"].evidence == str(cursor)
    assert agents["cursor"].target == home / ".cursor/mcp.json"
    assert agents["jan"].evidence == str(jan)


def test_windows_appdata_cli_and_msix(layout):
    home, _ = layout
    claude = fixture_file(home / "Local/AnthropicClaude/claude.exe")
    cli = fixture_file(home / "Roaming/npm/claude.cmd")
    devin = fixture_file(home / "Roaming/devin/mcp_config.json")
    agents = scan(layout, "win32")
    assert agents["claude-desktop"].evidence == str(claude)
    assert agents["claude-desktop"].target == home / "Roaming/Claude/claude_desktop_config.json"
    assert agents["claude-code"].executable == str(cli)
    assert agents["devin"].evidence == str(devin)
    assert agents["xiaomi-mimo-code"].target == home / "Local/mimocode/mimocode.jsonc"
    claude.unlink()
    package = home / "Local/Packages/AnthropicPBC.Claude_example"
    package.mkdir(parents=True)
    packaged = scan(layout, "win32")["claude-desktop"]
    assert packaged.evidence == str(package)
    assert packaged.target == package / "LocalCache/Roaming/Claude/claude_desktop_config.json"


def test_detected_manual_all_none_and_explicit(layout, capsys):
    home, _ = layout
    marker = b'{"secret":"fixture-secret", /* jsonc */ "context_servers":{}}'
    fixture_file(home / "xdg-config/zed/settings.json", marker)
    fixture_file(home / ".hermes/config.yaml")
    (home / "bin").mkdir()
    fixture_file(home / "bin/gemini", b"not run", 0o700)
    agents = list(scan(layout).values())
    selected = client_setup.choose_agents(agents, "auto")
    assert [item.client.id for item in selected] == ["gemini-cli"]
    assert not client_setup.choose_agents(agents, "none")
    assert [item.client.id for item in client_setup.choose_agents(agents, "claude-desktop,zed")] == ["claude-desktop"]
    assert {"codex", "gemini-cli", "claude-desktop"} < {
        item.client.id for item in client_setup.choose_agents(agents, "all")
    }
    with pytest.raises(ValueError, match="not-a-client"):
        client_setup.choose_agents(agents, "not-a-client")
    captured = capsys.readouterr().out
    assert "需手动配置" in captured and "可自动配置" in captured
    assert "fixture-secret" not in captured


@pytest.mark.parametrize("identifier", ["claude-code", "codex", "claude-desktop"])
def test_merge_preserves_other_entries_backup_and_rollback(layout, identifier):
    home, _ = layout
    agent = scan(layout)[identifier]
    previous = (b'# keep this comment\nmodel = "example"\n[mcp_servers.other]\ncommand = "other"\n'
                if identifier == "codex" else
                b'\xef\xbb\xbf{\r\n "settings":{"keep":true}, "mcpServers":{"other":{"command":"other"}}\r\n}\r\n')
    fixture_file(agent.target, previous)
    journal = home / "proofmesh-journal"
    argv = [r"C:\Program Files\Python\python.exe", "-I", "fixture client.pyz", "mcp", "example"]
    backup = agent_config.merge_registration(agent, "proofmesh-test", argv, journal)
    assert backup.read_bytes() == previous
    if os.name != "nt":
        assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    snapshot = agent.target.read_bytes()
    assert agent_config.merge_registration(agent, "proofmesh-test", argv, journal) is None
    assert agent.target.read_bytes() == snapshot
    assert len(list(journal.glob("*.json"))) == 1
    if identifier == "codex":
        parsed = tomllib.loads(snapshot.decode())
        assert snapshot.startswith(previous)
        assert parsed["mcp_servers"]["other"]["command"] == "other"
        servers = parsed["mcp_servers"]
    else:
        parsed = json.loads(snapshot.decode("utf-8-sig"))
        assert parsed["settings"]["keep"]
        servers = parsed["mcpServers"]
    assert servers["proofmesh-test"]["command"] == argv[0]
    assert servers["proofmesh-test"]["args"] == argv[1:]
    assert agent_config.rollback(journal) == ([agent.target], [])
    assert agent.target.read_bytes() == previous
    assert agent_config.rollback(journal) == ([], [])


def test_multiple_writes_and_rollback_conflicts_keep_backups(layout):
    home, _ = layout
    agents = scan(layout)
    target = agents["gemini-cli"].target
    journal = home / "proofmesh-journal"
    first = ["python", "one"]
    agent_config.merge_registration(agents["gemini-cli"], "proofmesh-one", first, journal)
    with pytest.raises(ValueError, match="同名"):
        agent_config.merge_registration(agents["gemini-cli"], "proofmesh-one", ["python", "other"], journal)
    agent_config.merge_registration(agents["gemini-cli"], "proofmesh-two", ["python", "two"], journal)
    agent_config.merge_registration(agents["claude-desktop"], "proofmesh-one", first, journal)
    installed = target.read_bytes()
    changed = installed.replace(b'"one"', b'"other"').replace(b'"two"', b'"custom"')
    target.write_bytes(changed)
    restored, conflicts = agent_config.rollback(journal)
    assert restored == [agents["claude-desktop"].target]
    assert not restored[0].exists()
    assert conflicts[0][0] == target and conflicts[0][1].is_file()
    assert target.read_bytes() == changed
    target.write_bytes(installed)
    assert agent_config.rollback(journal) == ([target, target], [])
    assert not target.exists()


@pytest.mark.parametrize("answer, expected", [("", ["first", "second"]), ("2", ["second"]), ("0", [])])
def test_client_picker_selection(monkeypatch, answer, expected):
    monkeypatch.setattr("builtins.input", lambda _: answer)
    assert client_setup.select("客户端", [("first", "第一"), ("second", "第二")],
                               multiple=True, default_all=True) == expected


def test_no_terminal_does_not_login_or_touch_files(layout, monkeypatch, capsys):
    monkeypatch.setattr(client_setup, "discover", lambda: list(scan(layout).values()))
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    monkeypatch.setattr(client_setup, "device_login", lambda _: pytest.fail("unexpected login"))
    host = "http://127.0.0.1:1"
    for flags, expected in (({}, 2), ({"yes": True}, 2), ({"yes": True, "role": "planner"}, None),
                            ({"dry_run": True}, None)):
        assert client_setup.install(host, **flags) == expected
    assert not client_setup.profile_root().exists()
    output = capsys.readouterr().out
    assert "未检测到已安装的 Agent" in output
    assert "未执行安装" in output


def test_macos_warns_interactive_only(monkeypatch, capsys):
    monkeypatch.setattr(client_setup.sys, "platform", "darwin")
    monkeypatch.setattr(client_setup, "discover", lambda: [])
    monkeypatch.setattr(client_setup.sys, "stdin", io.StringIO())
    assert client_setup.install("http://127.0.0.1:1", dry_run=True) is None
    assert "macOS 仅支持交互式 MCP" in capsys.readouterr().out


def test_client_archive_sha256():
    assert sha256() == hashlib.sha256(archive()).hexdigest()


def test_client_archive_is_reproducible_across_time():
    archive.cache_clear()
    first = archive()
    time.sleep(1.1)
    archive.cache_clear()
    assert archive() == first


def test_installer_downloads_with_timeouts():
    shell = installer("install.sh", "https://host.example")
    for flag in ("--retry 2", "--retry-delay 1", "--connect-timeout 10", "--max-time 120"):
        assert flag in shell
    assert "client.pyz.sha256" in shell
    assert "-TimeoutSec 120" in installer("install.ps1", "https://host.example")
    assert "client.pyz.sha256" in installer("install.ps1", "https://host.example")


@pytest.mark.skipif(os.name == "nt", reason="POSIX installer")
def test_posix_pipe_forwards_flags_and_previews_without_tty(layout, tmp_path):
    home, _ = layout
    bundled = tmp_path / "client.pyz"
    bundled.write_bytes(archive())
    fixture_file(home / "bin/python3", f'#!/bin/sh\nexec "{sys.executable}" "$@"\n'.encode(), 0o700)
    fixture_file(home / "bin/curl", b'#!/bin/sh\n'
                 b'last=""\n'
                 b'for arg in "$@"; do last="$arg"; done\n'
                 b'case "$last" in\n'
                 b'  *client.pyz.sha256) printf "%s\\n" "$FIXTURE_SHA" ;;\n'
                 b'  *) exec /bin/cp "$FIXTURE_ARCHIVE" "$3" ;;\n'
                 b'esac\n', 0o700)
    fixture_file(home / "bin/claude", b"never execute", 0o700)
    host = "http://127.0.0.1:1"
    staging = tmp_path / "staging"
    staging.mkdir()
    for tool in ("uname", "mktemp", "rm"):
        (home / "bin" / tool).symlink_to(system_tool(tool))
    env = dict(os.environ, TMPDIR=str(staging), FIXTURE_ARCHIVE=str(bundled),
               FIXTURE_SHA=hashlib.sha256(bundled.read_bytes()).hexdigest(),
               PATH=str(home / "bin") + ":/usr/bin:/bin")
    for args in ([], ["--dry-run", "--clients", "none"], ["--uninstall"]):
        result = subprocess.run(["/bin/sh", "-s", "--", *args], start_new_session=True, capture_output=True,
                                text=True, input=installer("install.sh", host), env=env, check=False)
        if not args:
            assert result.returncode == 2
            assert "[claude-code]" in result.stdout and "预览 MCP 客户端：claude-code" in result.stdout
            assert "未执行安装" in result.stdout
        elif "--dry-run" in args:
            assert result.returncode == 0
            assert "预览 MCP 客户端：无" in result.stdout
        else:
            assert result.returncode == 0
            assert "没有可撤销" in result.stdout
    assert not (home / ".claude.json").exists()
    assert not list(staging.iterdir())


LEGACY_HOST = "http://127.0.0.1:1"


def legacy_profile(tmp_path, host=LEGACY_HOST):
    profile = tmp_path / ("profile-" + hashlib.sha256(host.encode()).hexdigest()[:8])
    profile.mkdir()
    (profile / "profile.json").write_text(json.dumps({"host": host}), encoding="utf-8")
    return profile


def legacy_args(profile):
    return ["-I", str(profile / "client.pyz"), "mcp", str(profile)]


def test_legacy_uninstall_removes_old_mcp_entries(layout, tmp_path):
    home, _ = layout
    agents = scan(layout)
    claude, codex = agents["claude-code"], agents["codex"]
    profile = legacy_profile(tmp_path)
    fixture_file(claude.target, json.dumps({
        "mcpServers": {"proofmesh-old": {"command": "python", "args": legacy_args(profile)}},
        "other": {"keep": 1},
    }).encode())
    fixture_file(codex.target, ("model = \"keep\"\n\n[mcp_servers.proofmesh-old]\n"
                                "command = \"python\"\nargs = " + json.dumps(legacy_args(profile)) +
                                "\n\n[other]\nkeep = 1\n").encode())
    removed, manual, skipped = agent_config.legacy_uninstall([claude, codex], LEGACY_HOST)
    assert manual == [] and skipped == []
    assert sorted(name for _, name in removed) == ["proofmesh-old", "proofmesh-old"]
    assert json.loads(claude.target.read_text(encoding="utf-8")) == {"mcpServers": {}, "other": {"keep": 1}}
    with codex.target.open("rb") as stream:
        assert tomllib.load(stream) == {"model": "keep", "other": {"keep": 1}}


def test_legacy_uninstall_keeps_other_hosts(layout, tmp_path):
    home, _ = layout
    claude = scan(layout)["claude-code"]
    mine, other = legacy_profile(tmp_path, LEGACY_HOST), legacy_profile(tmp_path, "http://other.example")
    fixture_file(claude.target, json.dumps({"mcpServers": {
        "proofmesh-mine": {"command": "python", "args": legacy_args(mine)},
        "proofmesh-other": {"command": "python", "args": legacy_args(other)},
    }}).encode())
    removed, manual, skipped = agent_config.legacy_uninstall([claude], LEGACY_HOST)
    assert [name for _, name in removed] == ["proofmesh-mine"]
    assert manual == []
    assert any(owner == "http://other.example" for _, _, owner in skipped)
    assert json.loads(claude.target.read_text(encoding="utf-8"))["mcpServers"].keys() == {"proofmesh-other"}


def test_legacy_uninstall_removes_current_host_in_shared_protected_file(layout, tmp_path):
    home, _ = layout
    claude = scan(layout)["claude-code"]
    mine, other = legacy_profile(tmp_path), legacy_profile(tmp_path, "http://other.example")
    fixture_file(claude.target, json.dumps({"mcpServers": {
        "proofmesh-mine": {"command": "python", "args": legacy_args(mine)},
        "proofmesh-other": {"command": "python", "args": legacy_args(other)},
    }}).encode())
    removed, manual, skipped = agent_config.legacy_uninstall(
        [claude], LEGACY_HOST, protected_entries={(claude.target, "proofmesh-other")})
    assert [name for _, name in removed] == ["proofmesh-mine"]
    assert manual == []
    assert any(name == "proofmesh-other" for _, name, _ in skipped)
    assert json.loads(claude.target.read_text(encoding="utf-8"))["mcpServers"].keys() == {"proofmesh-other"}


def test_legacy_uninstall_skips_protected_files(layout, tmp_path):
    home, _ = layout
    claude = scan(layout)["claude-code"]
    profile = legacy_profile(tmp_path)
    fixture_file(claude.target, json.dumps({"mcpServers": {
        "proofmesh-mine": {"command": "python", "args": legacy_args(profile)},
    }}).encode())
    removed, manual, skipped = agent_config.legacy_uninstall(
        [claude], LEGACY_HOST, protected_paths=[claude.target])
    assert removed == [] and manual == []
    assert any("journal" in reason for _, _, reason in skipped)
    assert json.loads(claude.target.read_text(encoding="utf-8"))["mcpServers"].keys() == {"proofmesh-mine"}


@pytest.mark.parametrize("style", ["dotdot", "symlink"])
def test_legacy_uninstall_normalizes_protected_path(layout, tmp_path, style):
    from proofmesh.agent_discovery import Agent
    from proofmesh.clients import find

    home, _ = layout
    profile = legacy_profile(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    config = real / "claude.json"
    config.write_text(json.dumps({"mcpServers": {
        "proofmesh-mine": {"command": "python", "args": legacy_args(profile)},
    }}), encoding="utf-8")
    if style == "dotdot":
        (tmp_path / "sub").mkdir()
        target = tmp_path / "sub" / ".." / "real" / "claude.json"
    else:
        link = tmp_path / "link"
        try:
            link.symlink_to(real, target_is_directory=True)
        except OSError:
            pytest.skip("symlink unavailable")
        target = link / "claude.json"
    agent = Agent(find("claude-code"), str(target), target)
    removed, manual, skipped = agent_config.legacy_uninstall(
        [agent], LEGACY_HOST, protected_paths=[config])
    assert removed == [] and manual == []
    assert any("journal" in reason for _, _, reason in skipped)
    assert json.loads(config.read_text(encoding="utf-8"))["mcpServers"].keys() == {"proofmesh-mine"}


def test_legacy_uninstall_reports_malformed_configs(layout):
    home, _ = layout
    agents = scan(layout)
    claude, codex = agents["claude-code"], agents["codex"]
    fixture_file(claude.target, b'{"mcpServers":')
    fixture_file(codex.target, b'[broken')
    removed, manual, skipped = agent_config.legacy_uninstall([claude, codex], LEGACY_HOST)
    assert removed == [] and skipped == []
    assert {path for path, _, _ in manual} == {claude.target, codex.target}


def test_legacy_uninstall_rechecks_a_changed_entry(layout, tmp_path, monkeypatch):
    home, _ = layout
    claude = scan(layout)["claude-code"]
    profile = legacy_profile(tmp_path)
    original = json.dumps({"mcpServers": {"proofmesh-old": {
        "command": "python", "args": legacy_args(profile)}}}).encode()
    changed = b'{"mcpServers":{"proofmesh-old":{"command":"other"}}}'
    fixture_file(claude.target, original)
    real_read = agent_config._read
    calls = {"count": 0}

    def read(path):
        calls["count"] += 1
        return original if calls["count"] == 1 else changed

    monkeypatch.setattr(agent_config, "_read", read)
    removed, manual, skipped = agent_config.legacy_uninstall([claude], LEGACY_HOST)
    assert removed == [] and skipped == []
    assert any(path == claude.target and "条目已变化" in reason for path, _, reason in manual)
    assert calls["count"] >= 2
    monkeypatch.setattr(agent_config, "_read", real_read)


def test_legacy_uninstall_leaves_unrecognised_entries(layout):
    home, _ = layout
    claude = scan(layout)["claude-code"]
    fixture_file(claude.target, b'{"mcpServers":{"proofmesh-foreign":{"command":"other"}}}')
    removed, manual, skipped = agent_config.legacy_uninstall([claude], LEGACY_HOST)
    assert removed == [] and manual == [] and skipped == []
    assert json.loads(claude.target.read_text(encoding="utf-8"))["mcpServers"].keys() == {
        "proofmesh-foreign"}


@pytest.mark.parametrize("identifier", ["claude-code", "codex"])
def test_rollback_of_changed_file_removes_only_unchanged_entry(layout, identifier):
    home, _ = layout
    agent = scan(layout)[identifier]
    journal = home / "proofmesh-journal"
    original = b'model = "fixture"\n' if identifier == "codex" else b'{"small": 1.00000000000001}'
    fixture_file(agent.target, original, mode=0o640)
    agent_config.merge_registration(agent, "proofmesh-one", ["python", "one"], journal)
    installed = agent.target.read_bytes()
    changed = installed.replace(b'"fixture"', b'"chosen"') if identifier == "codex" else installed.replace(
        b'1.00000000000001', b'1.00000000000002')
    agent.target.write_bytes(changed)
    assert agent_config.rollback(journal) == ([agent.target], [])
    updated = agent.target.read_bytes()
    assert b"proofmesh-one" not in updated
    assert b'"chosen"' in updated if identifier == "codex" else b"1.00000000000002" in updated
    if os.name != "nt":
        assert stat.S_IMODE(agent.target.stat().st_mode) == 0o640


def test_background_prover_uses_detected_cli_directory(layout, monkeypatch):
    agent_dir = layout[0] / ".local/bin"
    exe = fixture_file(agent_dir / "codex", b"not run", 0o700)
    answers = iter(("1", "fixture-model", ""))
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    config = client_setup.settings("prover", providers={"codex": str(exe)})
    assert config["path"].split(os.pathsep)[0] == str(agent_dir)
    assert config["exe"] == str(exe.resolve())


