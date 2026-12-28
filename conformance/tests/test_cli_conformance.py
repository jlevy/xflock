"""Meta-tests for the black-box CLI conformance harness (`conformance/cli/`)."""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CLI_RUNNER = REPO_ROOT / "conformance" / "cli" / "run_cli_conformance.py"


def _cmd_str(argv: list[str]) -> str:
    return subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)


def test_cli_conformance_fails_immediately_when_entrypoint_is_missing(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist_xflock"
    proc = subprocess.run(
        [sys.executable, str(CLI_RUNNER), "--cli-cmd", _cmd_str([str(missing)])],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=20.0,
    )
    assert proc.returncode != 0
    assert "does not exist" in proc.stderr or "not found" in proc.stderr


def test_cli_conformance_negative_probe_catches_broken_cli(tmp_path: Path) -> None:
    broken = tmp_path / "broken_cli.py"
    broken.write_text("import sys; sys.exit(0)\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(CLI_RUNNER), "--cli-cmd", _cmd_str([sys.executable, str(broken)])],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30.0,
    )
    assert proc.returncode != 0
    assert "FAIL " in proc.stdout


def test_cli_conformance_passes_against_source_module_entrypoint() -> None:
    # Fast smoke check against `python -P -m xflock` (packaged wheel is tested in `make conformance`).
    cmd = _cmd_str([sys.executable, "-P", "-m", "xflock"])
    proc = subprocess.run(
        [sys.executable, str(CLI_RUNNER), "--cli-cmd", cmd, "--module-cmd", cmd],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120.0,
    )
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    assert "0 failed" in proc.stdout


def test_cli_conformance_rejects_conflicting_or_missing_flags() -> None:
    for args in ([], ["--build-python-wheel", "--cli-cmd", "xflock"]):
        proc = subprocess.run(
            [sys.executable, str(CLI_RUNNER), *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        assert proc.returncode != 0
