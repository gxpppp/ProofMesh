"""Regression coverage for issue #255: macOS reports EPERM for an empty group.

macOS raises PermissionError (EPERM) where Linux raises ProcessLookupError
(ESRCH) when the compiler's process group has no signalable member left. The
cleanup must treat both as "nothing left to kill", otherwise one successful
compile is reported as a failure on macOS.
"""

import os
import sys

import pytest

from proofmesh import verifier as verifier_module


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group cleanup")
def test_group_cleanup_keeps_the_compile_result_when_killpg_is_refused(tmp_path, monkeypatch):
    """A refused group cleanup must not turn a finished compile into a failure."""
    calls = []

    def refuse(pid, sig):
        calls.append((pid, sig))
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "killpg", refuse)
    with (tmp_path / "log").open("wb+") as output:
        code, _ = verifier_module.run_compiler([sys.executable, "-S", "-c", "pass"], output=output,
                                                cwd=tmp_path, timeout=30, local=True)
    assert code == 0
    assert calls, "the compiler's process group was never cleaned up"


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group cleanup")
def test_group_cleanup_still_reports_a_failing_compile(tmp_path, monkeypatch):
    """The cleanup tolerance must not swallow the compiler's own exit code."""
    def refuse(pid, sig):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "killpg", refuse)
    with (tmp_path / "log").open("wb+") as output:
        code, _ = verifier_module.run_compiler([sys.executable, "-S", "-c", "raise SystemExit(3)"],
                                                output=output, cwd=tmp_path, timeout=30, local=True)
    assert code == 3
