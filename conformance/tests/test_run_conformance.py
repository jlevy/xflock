"""Tests for how the Tier 2 runner treats capabilities the host does not have."""

from __future__ import annotations

import copy
import errno
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

CONFORMANCE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = CONFORMANCE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from conformance import parity_classes, run_conformance  # noqa: E402

DRIVER = subprocess.list2cmdline(
    [sys.executable, str(REPO_ROOT / "python" / "tests" / "conformance_driver.py")]
)
GATED = "basic-lifecycle-and-make-parents"
UNGATED = "operator-release-token-validation"


CORE_SCENARIOS = json.loads(run_conformance.DEFAULT_SCENARIOS_FILE.read_text(encoding="utf-8"))
TWO_SCENARIOS = [f"--driver=python={DRIVER}", f"--scenario={GATED}", f"--scenario={UNGATED}"]


@pytest.fixture
def gate_on(tmp_path: Path) -> Callable[[str], list[str]]:
    """Arguments that run two core scenarios, one of which needs the given capability."""

    def argv(capability: str) -> list[str]:
        doc = copy.deepcopy(CORE_SCENARIOS)
        for scenario in doc["scenarios"]:
            if scenario["id"] == GATED:
                scenario["requires_capabilities"] = [capability]
        scenarios_file = tmp_path / "scenarios.json"
        scenarios_file.write_text(json.dumps(doc), encoding="utf-8")
        return [*TWO_SCENARIOS, f"--scenarios-file={scenarios_file}"]

    return argv


@pytest.fixture
def no_symlinks(monkeypatch: pytest.MonkeyPatch) -> None:
    def symlink(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "symlink", symlink)


@pytest.mark.usefixtures("no_symlinks")
def test_a_missing_required_capability_fails_the_run() -> None:
    with pytest.raises(RuntimeError, match=r"lacks required capabilities \['symlink'\]"):
        run_conformance.main([*TWO_SCENARIOS, "--require-capabilities=symlink"])


@pytest.mark.usefixtures("no_symlinks")
def test_a_skipped_scenario_is_named_with_the_capability_it_needs(
    gate_on: Callable[[str], list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_conformance.main(gate_on("symlink")) == 0
    out = capsys.readouterr().out
    assert "executed=1" in out
    assert f"skipped {GATED}: this host lacks symlink" in out


def test_an_unknown_capability_name_fails_the_run(
    gate_on: Callable[[str], list[str]], tmp_path: Path
) -> None:
    """A misspelt name would otherwise skip its scenario on every host."""
    with pytest.raises(ValueError, match=rf"{GATED} .*unknown capabilities \['symlinks'\]"):
        run_conformance.main(gate_on("symlinks"))
    with pytest.raises(ValueError, match=r"--require-cap.*unknown capabilities \['symlinks'\]"):
        run_conformance.main([*TWO_SCENARIOS, "--require-capabilities=symlinks"])

    driver = tmp_path / "driver.py"
    driver.write_text('print(\'{"surface": "python", "capabilities": {"forks": false}}\')\n')
    argv = [f"--driver=python={subprocess.list2cmdline([sys.executable, str(driver)])}"]
    with pytest.raises(ValueError, match=r"driver.*unknown capabilities \['forks'\]"):
        run_conformance.main(argv)


def test_every_capability_that_a_scenario_needs_is_required_on_some_ci_leg() -> None:
    ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    legs = re.findall(r"^ +capabilities: *(\S+)$", ci, re.M)
    assert len(legs) == 3
    required = {name for leg in legs for name in leg.split(",")}
    needed = {c for s in CORE_SCENARIOS["scenarios"] for c in s.get("requires_capabilities", ())}
    assert needed <= required <= run_conformance.CAPABILITIES


TWO_UIDS = run_conformance.TWO_UIDS
TWO_UID_SCENARIO = "hidden-procfs-live-foreign-uid-never-dead"


@pytest.fixture
def probes(monkeypatch: pytest.MonkeyPatch) -> list[None]:
    """Replace the probe that uses `sudo`, and record its calls. The host has no second uid."""
    calls: list[None] = []

    def probe() -> bool:
        calls.append(None)
        return False

    monkeypatch.setattr(run_conformance, "can_hide_a_second_uid", probe)
    return calls


def test_an_ordinary_run_never_calls_sudo(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The fixture `sudo_is_never_called` fails the test if this run calls it."""
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    argv = [f"--driver=python={DRIVER}", f"--scenario={TWO_UID_SCENARIO}", f"--scenario={UNGATED}"]
    assert run_conformance.main(argv) == 0
    assert (
        f"skipped {TWO_UID_SCENARIO}: {TWO_UIDS} was not requested "
        "(set XFLOCK_CONFORMANCE_SUDO=1 to let the runner use sudo)"
    ) in capsys.readouterr().out
    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert TWO_UIDS not in makefile and "XFLOCK_CONFORMANCE_SUDO" not in makefile


def test_a_second_uid_is_probed_once_when_requested(
    monkeypatch: pytest.MonkeyPatch, probes: list[None], capsys: pytest.CaptureFixture[str]
) -> None:
    argv = [f"--driver=python={DRIVER}", f"--scenario={TWO_UID_SCENARIO}", f"--scenario={UNGATED}"]
    with pytest.raises(RuntimeError, match=rf"lacks required capabilities \['{TWO_UIDS}'\]"):
        run_conformance.main([*argv, f"--require-capabilities={TWO_UIDS}"])
    assert len(probes) == 1

    monkeypatch.setenv("XFLOCK_CONFORMANCE_SUDO", "1")
    # Two drivers of one language have no parity to compare, which is reported after both ran.
    with pytest.raises(parity_classes.ParitySentinelError):
        run_conformance.main([*argv, f"--driver=other={DRIVER}"])
    assert len(probes) == 2
    out = capsys.readouterr().out
    assert out.count(f"skipped {TWO_UID_SCENARIO}: this host lacks {TWO_UIDS}\n") == 2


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
    assert run_conformance.can_hide_a_second_uid() is False
    assert commands == ([("sudo", "-n", "true")] if tried else [])
