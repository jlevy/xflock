"""Tests for how the Tier 2 runner treats capabilities the host does not have."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

CONFORMANCE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = CONFORMANCE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from conformance import run_conformance  # noqa: E402

GATED = "basic-lifecycle-and-make-parents"
UNGATED = "operator-release-token-validation"


@pytest.fixture
def argv(tmp_path: Path) -> list[str]:
    """Run two core scenarios, one of which needs a capability that no host has."""
    doc = json.loads(run_conformance.DEFAULT_SCENARIOS_FILE.read_text(encoding="utf-8"))
    for scenario in doc["scenarios"]:
        if scenario["id"] == GATED:
            scenario["requires_capabilities"] = ["time_travel"]
    scenarios_file = tmp_path / "scenarios.json"
    scenarios_file.write_text(json.dumps(doc), encoding="utf-8")
    driver = [sys.executable, str(REPO_ROOT / "python" / "tests" / "conformance_driver.py")]
    return [
        f"--driver=python={subprocess.list2cmdline(driver)}",
        f"--scenarios-file={scenarios_file}",
        f"--scenario={GATED}",
        f"--scenario={UNGATED}",
    ]


def test_a_missing_required_capability_fails_the_run(argv: list[str]) -> None:
    with pytest.raises(RuntimeError, match=r"lacks required capabilities \['time_travel'\]"):
        run_conformance.main([*argv, "--require-capabilities=symlink,time_travel"])


def test_a_skipped_scenario_is_named_with_the_capability_it_needs(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_conformance.main(argv) == 0
    out = capsys.readouterr().out
    assert "executed=1" in out
    assert f"skipped {GATED}: this host lacks time_travel" in out


@pytest.mark.parametrize(
    ("release", "tried"),
    [
        ("5.7.19-generic", False),
        ("4.19.0", False),
        ("custom", False),
        ("5.8.0", True),
        ("6.1", True),
    ],
)
def test_hidepid_is_never_mounted_on_a_kernel_where_it_would_reach_the_host(
    monkeypatch: pytest.MonkeyPatch, release: str, tried: bool
) -> None:
    commands: list[tuple[str, ...]] = []

    def failing_run(argv: tuple[str, ...], **_: object) -> SimpleNamespace:
        commands.append(argv)
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(os, "uname", lambda: SimpleNamespace(release=release), raising=False)
    monkeypatch.setattr(shutil, "which", str)
    monkeypatch.setattr(subprocess, "run", failing_run)
    driver = run_conformance.DriverSpec(name="python", argv=("unused",), raw="unused")

    assert run_conformance.can_hide_a_second_uid(driver) is False
    assert commands == ([("sudo", "-n", "true")] if tried else [])
