"""Tests for how the Tier 2 runner treats capabilities the host does not have."""

from __future__ import annotations

import ast
import errno
import inspect
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

CONFORMANCE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = CONFORMANCE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from conformance import parity_classes, run_conformance, run_packaged_suite  # noqa: E402

DRIVER = subprocess.list2cmdline(
    [sys.executable, str(REPO_ROOT / "python" / "tests" / "conformance_driver.py")]
)
GATED = "basic-lifecycle-and-make-parents"
UNGATED = "operator-release-token-validation"

SCENARIOS = run_conformance.load_scenarios(
    [REPO_ROOT / rel_file for rel_file in run_conformance.SCENARIO_FILES]
)


@pytest.fixture
def argv(tmp_path: Path) -> list[str]:
    """Run two scenarios of a copy of the core file, one of which needs a symlink."""
    scenarios = [
        {**s, "requires_capabilities": ["symlink"]} if s["id"] == GATED else s for s in SCENARIOS
    ]
    scenarios_file = tmp_path / "scenarios.json"
    scenarios_file.write_text(json.dumps({"scenarios": scenarios}), encoding="utf-8")
    return [
        f"--driver=python={DRIVER}",
        f"--scenarios-file={scenarios_file}",
        f"--scenario={GATED}",
        f"--scenario={UNGATED}",
    ]


@pytest.fixture
def no_symlinks(monkeypatch: pytest.MonkeyPatch) -> None:
    def symlink(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "symlink", symlink)


@pytest.mark.usefixtures("no_symlinks")
def test_a_missing_required_capability_fails_the_run(argv: list[str]) -> None:
    with pytest.raises(RuntimeError, match=r"lacks required capabilities \['symlink'\]"):
        run_conformance.main([*argv, "--require-capabilities=symlink"])


def test_the_packaged_suite_passes_required_capabilities_on(
    argv: list[str], capfd: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(subprocess.CalledProcessError):
        run_packaged_suite.main([argv[0], "--require-capabilities=time_travel"])
    assert "names unknown capabilities ['time_travel']" in capfd.readouterr().err


def _rewrite_scenario(argv: list[str], scenario_id: str, step: dict[str, Any]) -> None:
    """Change the first step of one scenario in the file that `argv` names."""
    path = Path(argv[1].removeprefix("--scenarios-file="))
    doc = json.loads(path.read_text(encoding="utf-8"))
    (scenario,) = (item for item in doc["scenarios"] if item["id"] == scenario_id)
    scenario["steps"][0] |= step
    path.write_text(json.dumps(doc), encoding="utf-8")


# The real driver, as a port that cannot tell when a process started. It calls itself typescript,
# because parity needs two surfaces.
UNJUDGING_DRIVER = """
import contextlib, io, runpy, sys
from xflock import _liveness

real_times = _liveness._process_identity_times
_liveness._process_identity_times = lambda *a, **k: (None, real_times(*a, **k)[1])
if sys.argv[1] != "identity":  # which reports a reclaim after a reboot as a local file system
    _liveness._probe_owner_liveness = lambda *a, **k: None
sys.argv = [DRIVER, *sys.argv[1:]]
if sys.argv[1] != "meta":
    runpy.run_path(DRIVER, run_name="__main__")
    sys.exit()
out = io.StringIO()
with contextlib.redirect_stdout(out), contextlib.suppress(SystemExit):
    runpy.run_path(DRIVER, run_name="__main__")
print(out.getvalue().replace('"surface": "python"', '"surface": "typescript"'))
"""
WINDOWS_DECLINED = parity_classes.DECLINED_SCENARIOS["typescript@win32"]


@pytest.fixture
def unjudging(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Give TypeScript the limits that it has on Windows, and return the argument for its driver."""
    here = f"typescript@{sys.platform}"
    monkeypatch.setattr(parity_classes, "_WITHOUT_PROCESS_TIMES", frozenset({here}))
    monkeypatch.setitem(parity_classes.DECLINED_SCENARIOS, here, WINDOWS_DECLINED)
    driver = REPO_ROOT / "python" / "tests" / "conformance_driver.py"
    path = tmp_path / "unjudging_driver.py"
    path.write_text(UNJUDGING_DRIVER.replace("DRIVER", repr(str(driver))), encoding="utf-8")
    return f"--driver=typescript={subprocess.list2cmdline([sys.executable, str(path)])}"


def _scenarios_with_a_judged_holder() -> list[str]:
    states = ("running", "dead")
    return [
        str(scenario["id"])
        for scenario in SCENARIOS
        if not scenario.get("requires_capabilities")
        and any(step.get("expect", {}).get("holder_state") in states for step in scenario["steps"])
    ]


def test_a_port_that_cannot_judge_holders_runs_as_far_as_it_can(
    unjudging: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """The Windows CI job is the only other run of the declined steps."""
    judged = _scenarios_with_a_judged_holder()
    assert len(judged) >= 6
    wanted = sorted({*judged, *WINDOWS_DECLINED})
    argv = [f"--driver=python={DRIVER}", unjudging, *(f"--scenario={sid}" for sid in wanted)]
    assert run_conformance.main(argv) == 0
    out = capsys.readouterr().out
    assert f"executed={len(wanted) - len(WINDOWS_DECLINED)} declined={len(WINDOWS_DECLINED)}" in out
    assert "declined start-time-malformed-future-and-recycled: run up to step 11, which" in out
    assert "declined two-operators-racing-release-at-most-one-wins: not run" in out


def _edit_steps(tmp_path: Path, scenario_id: str, edits: dict[int, dict[str, Any]]) -> list[str]:
    """Write a scenario file with other expectations, and return the arguments that run it."""
    scenarios = json.loads(json.dumps(SCENARIOS))
    (scenario,) = (item for item in scenarios if item["id"] == scenario_id)
    for index, expect in edits.items():
        scenario["steps"][index]["expect"] |= expect
    path = tmp_path / "edited.json"
    path.write_text(json.dumps({"scenarios": scenarios}), encoding="utf-8")
    return [f"--scenarios-file={path}", f"--scenario={scenario_id}"]


@pytest.mark.parametrize(
    ("scenario_id", "index", "expect"),
    [
        # A late release that removes the lock of the next holder.
        ("aba-evicted-holder-late-release", 3, {"released": True}),
        # In a declined scenario, before the step that the port refuses.
        ("v1x-minor-forward-compat-and-v2-fail-closed", 0, {"holder_state": "contended"}),
        ("lock-name-informational-renamed-lock-valid", 3, {"released": False}),
    ],
)
def test_a_failure_before_the_declined_step_fails_the_run(
    unjudging: str, tmp_path: Path, scenario_id: str, index: int, expect: dict[str, Any]
) -> None:
    argv = _edit_steps(tmp_path, scenario_id, {index: expect})
    with pytest.raises(AssertionError, match=f"{scenario_id}#{index}: expected"):
        run_conformance.main([unjudging, *argv])


def test_a_port_that_reclaims_in_the_declined_step_fails_the_run(
    argv: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    sid = "live-process-reclaim-zombie-recycled-scope"
    here = f"python@{sys.platform}"
    monkeypatch.setitem(parity_classes.DECLINED_SCENARIOS, here, {sid: WINDOWS_DECLINED[sid]})
    message = rf"{sid}#7: expected holder_state='unknown', got 'dead'.*\(python declines step 8 on"
    with pytest.raises(AssertionError, match=message):
        run_conformance.main([*argv, f"--scenario={sid}"])

    sid = "v1x-minor-forward-compat-and-v2-fail-closed"
    monkeypatch.setitem(parity_classes.DECLINED_SCENARIOS, here, {sid: WINDOWS_DECLINED[sid]})
    with pytest.raises(AssertionError, match=rf"{sid}#4: expected ok=False, got True"):
        run_conformance.main([*argv, f"--scenario={sid}"])


def _change_answers(
    monkeypatch: pytest.MonkeyPatch, lock: str, change: dict[str, Any], *, first: int = 1
) -> None:
    """Change what the typescript driver answers to an acquire of `lock`, from the `first` one on."""
    real = run_conformance.run_driver_json
    asked = 0

    def run(driver: Any, args: list[str], **kwargs: Any) -> tuple[int, dict[str, Any]]:
        nonlocal asked
        rc, answer = real(driver, args, **kwargs)
        if driver.name == "typescript" and args[0] == "acquire" and Path(args[2]).name == lock:
            asked += 1
            if asked >= first:
                answer |= change
        return rc, answer

    monkeypatch.setattr(run_conformance, "run_driver_json", run)


@pytest.mark.parametrize(
    ("first", "change", "message"),
    [
        (1, {"error_kind": "io_error"}, "expected error_kind='timeout'"),
        (1, {"holder_state": "invalid"}, "expected holder_state='unknown'"),
        (2, {"ok": True}, "failure retry not idempotent"),
    ],
)
def test_the_declined_step_must_time_out_twice_with_an_unknown_holder(
    unjudging: str,
    monkeypatch: pytest.MonkeyPatch,
    first: int,
    change: dict[str, Any],
    message: str,
) -> None:
    sid = "v1x-minor-forward-compat-and-v2-fail-closed"
    _change_answers(monkeypatch, "v11.lock", change, first=first)
    with pytest.raises(AssertionError, match=f"{sid}#4: {message}"):
        run_conformance.main([unjudging, f"--scenario={sid}"])


def test_the_steps_before_the_declined_one_must_have_parity(
    unjudging: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    sid = "v1x-minor-forward-compat-and-v2-fail-closed"
    # No expectation of the scenario mentions the token.
    _change_answers(monkeypatch, "bare.lock", {"holder_token": "another"})
    argv = [f"--driver=python={DRIVER}", unjudging, f"--scenario={sid}", f"--scenario={UNGATED}"]
    with pytest.raises(parity_classes.ParityError, match=f"{sid}#3"):
        run_conformance.main(argv)


def test_a_port_that_records_when_a_process_started_must_judge_holders(
    argv: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    here = frozenset({f"python@{sys.platform}"})
    monkeypatch.setattr(parity_classes, "_WITHOUT_PROCESS_TIMES", here)
    with pytest.raises(RuntimeError, match="'python' records when its process started, so"):
        run_conformance.main(argv)


def test_every_failing_scenario_is_reported(argv: list[str]) -> None:
    other = "early-release-inside-scoped-block"
    _rewrite_scenario(argv, UNGATED, {"op": "acquire", "expect": {"ok": False}})
    _rewrite_scenario(argv, other, {"expect": {"ok": False}})
    with pytest.raises(AssertionError) as exc_info:
        run_conformance.main([*argv, f"--scenario={other}"])
    assert UNGATED in str(exc_info.value) and other in str(exc_info.value)


def test_boot_seconds_of_one_boot_may_differ_by_a_few_seconds() -> None:
    def identity(boot_id: str | None) -> dict[str, Any]:
        return {"owner": {"host": "h", "boot_id": boot_id}}

    fields = run_conformance._stable_identity_fields  # pyright: ignore[reportPrivateUsage]
    agree = run_conformance._boot_seconds_agree  # pyright: ignore[reportPrivateUsage]
    uuid = "0b0e1a5c-7f3a-4a63-9f4e-0a4c9d3f2b11"
    assert fields(identity("boot:100")) == fields(identity("boot:105"))
    assert fields(identity("boot:100")) != fields(identity(uuid)) != fields(identity(None))
    assert agree(identity("boot:100"), identity("boot:105"))
    assert not agree(identity("boot:100"), identity("boot:106"))
    # A value outside the grammar stays visible, so it differs from one of another language.
    for wrong in ("boot:0100", "boot:+100", "boot:1000000000000000", "boot:"):
        assert fields(identity(wrong)) != fields(identity("boot:100")), wrong


@pytest.mark.usefixtures("no_symlinks")
def test_a_skipped_scenario_is_named_with_the_capability_it_needs(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_conformance.main(argv) == 0
    out = capsys.readouterr().out
    assert "executed=1" in out
    assert f"skipped {GATED}: this host lacks symlink" in out


def test_an_unknown_capability_name_fails_the_run(argv: list[str], tmp_path: Path) -> None:
    """A misspelt name would otherwise skip its scenario on every host."""
    with pytest.raises(ValueError, match=r"--require-cap.*unknown capabilities \['symlinks'\]"):
        run_conformance.main([*argv, "--require-capabilities=symlinks"])

    driver = tmp_path / "driver.py"
    driver.write_text('print(\'{"surface": "python", "capabilities": {"forks": false}}\')\n')
    stub = f"--driver=python={subprocess.list2cmdline([sys.executable, str(driver)])}"
    with pytest.raises(ValueError, match=r"driver.*unknown capabilities \['forks'\]"):
        run_conformance.main([stub, *argv[1:]])

    scenarios_file = tmp_path / "scenarios.json"
    text = scenarios_file.read_text(encoding="utf-8")
    scenarios_file.write_text(text.replace('["symlink"]', '["symlinks"]'), encoding="utf-8")
    with pytest.raises(ValueError, match=r"scenario .*unknown capabilities \['symlinks'\]"):
        run_conformance.main(argv)


def test_every_capability_that_a_scenario_needs_is_required_on_some_ci_leg() -> None:
    ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    legs = re.findall(r"^ +capabilities: *(\S+)$", ci, re.M)
    assert len(legs) == 3
    required = {name for leg in legs for name in leg.split(",")}
    needed = {c for s in SCENARIOS for c in s.get("requires_capabilities", ())}
    assert needed <= required <= run_conformance.CAPABILITIES


def _ops_handled_by(function: Callable[..., object]) -> set[str]:
    """The names that the function compares its variable `op` with."""
    ops: set[str] = set()
    for node in ast.walk(ast.parse(inspect.getsource(function))):
        match node:
            case ast.Compare(left=ast.Name(id="op"), comparators=[ast.Constant(value=str(op))]):
                ops.add(op)
            case _:
                pass
    return ops


def test_the_runner_reads_every_scenario_file_and_knows_every_op() -> None:
    """The gates count a scenario as coverage, so it has to run."""
    files = {p.relative_to(REPO_ROOT).as_posix() for p in CONFORMANCE_DIR.glob("scenarios/*")}
    assert files == set(run_conformance.SCENARIO_FILES)
    ids = [s["id"] for s in SCENARIOS]
    assert len(ids) == len(set(ids))

    fs_ops = _ops_handled_by(run_conformance.apply_fs_op)
    step_ops = _ops_handled_by(run_conformance.run_scenario)
    assert run_conformance.FS_OPS == fs_ops
    assert {op["op"] for s in SCENARIOS for op in s.get("setup", ())} <= fs_ops
    assert {step["op"] for s in SCENARIOS for step in s["steps"]} <= fs_ops | step_ops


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


FAKE_SUDO = """#!/bin/sh
# Stand-in for sudo. Like sudo it drops the environment, but it changes neither uid nor mounts.
shift # -n
case "$*" in
  "unshare --mount --propagation private "*) ;; # The mount must never reach the host.
  unshare*) echo "$*" >&2; exit 64 ;;
esac
case $1 in
  unshare) while [ "$1" != -I ]; do shift; done; set -- "PYTHON" "$@" ;;
  setpriv) while [ "$1" != sh ]; do shift; done ;;
esac
exec env -i PATH="$PATH" "$@"
"""


@pytest.fixture
def fake_sudo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if sys.platform == "win32":
        pytest.skip("the hidepid scenario needs POSIX")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "sudo").write_text(FAKE_SUDO.replace("PYTHON", sys.executable), encoding="utf-8")
    (bin_dir / "sudo").chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir), prepend=os.pathsep)


def _driver_script(path: Path, source: str) -> run_conformance.DriverSpec:
    path.write_text(source, encoding="utf-8")
    argv = (sys.executable, str(path))
    return run_conformance.DriverSpec("stub", argv, subprocess.list2cmdline(argv))


@pytest.mark.usefixtures("fake_sudo")
def test_the_driver_behind_hidepid_gets_the_environment_and_no_file_holds_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp))
    monkeypatch.setenv("XFLOCK_TEST_VALUE", "a 'secret'\u00e9\n")
    driver = _driver_script(
        tmp_path / "driver.py",
        "import json, os, sys\n"
        "out = {'value': os.environ['XFLOCK_TEST_VALUE'], 'files': os.listdir(sys.argv[1])}\n"
        "print(json.dumps(out))\n",
    )
    rc, out = run_conformance.run_driver_json(driver, [str(tmp)], hidepid=True)
    assert (rc, out) == (0, {"value": "a 'secret'\u00e9\n", "files": []})


@pytest.mark.usefixtures("fake_sudo")
def test_the_driver_timeout_holds_behind_sudo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def kill(_self: object) -> None:
        raise PermissionError(errno.EPERM, "Operation not permitted")

    pid_file = tmp_path / "pid"
    driver = _driver_script(
        tmp_path / "driver.py",
        "import os, sys, time\n"
        "with open(sys.argv[1], 'w') as fh:\n"
        "    fh.write(str(os.getpid()))\n"
        "time.sleep(20)\n",
    )
    # `sudo` runs as root. Where this user may kill it, its command stays behind.
    monkeypatch.setattr(subprocess.Popen, "kill", kill)
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired, match=r"driver\.py.* timed out after 1\.5 sec"):
        run_conformance.run_driver_json(driver, [str(pid_file)], timeout=1.5, hidepid=True)
    assert time.monotonic() - started < 10.0
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text(encoding="utf-8")), 0)


@pytest.mark.usefixtures("fake_sudo")
@pytest.mark.skipif(sys.platform != "linux", reason="the scenario needs Linux procfs")
def test_a_runner_ended_by_sigterm_leaves_nothing_behind(tmp_path: Path) -> None:
    pids = tmp_path / "pids"
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    wrapper = _driver_script(
        tmp_path / "driver.py",
        f"""
import os, sys, time
if "acquire" in sys.argv:
    lock = sys.argv[sys.argv.index("--lock") + 1]
    with open({str(pids)!r} + ".new", "w") as fh:
        fh.write(f"{{os.getpid()}} {{open(lock + '/' + os.listdir(lock)[0]).read()}}")
    os.rename({str(pids)!r} + ".new", {str(pids)!r})
    time.sleep(60)
os.execv(sys.executable, [*{shlex.split(DRIVER)!r}, *sys.argv[1:]])
""",
    )
    runner = subprocess.Popen(
        [
            sys.executable,
            "-c",
            f"import sys; sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            "from conformance import run_conformance as r\n"
            "r.can_hide_a_second_uid = lambda *_: True\n"
            f"r.main(['--driver=python={wrapper.raw}', '--scenario={TWO_UID_SCENARIO}'])\n",
        ],
        env={**os.environ, "TMPDIR": str(tmp), run_conformance.SUDO_SWITCH: "1"},
    )
    try:
        deadline = time.monotonic() + 30.0
        while not pids.exists():
            assert runner.poll() is None and time.monotonic() < deadline
            time.sleep(0.02)
        assert len(os.listdir(tmp)) == 1
        driver_pid, _, owner = pids.read_text(encoding="utf-8").partition(" ")
        foreign_pid = int(json.loads(owner)["owner"]["pid"])
        assert Path(f"/proc/{foreign_pid}").exists()
        runner.terminate()
        assert runner.wait(timeout=20.0) == 128 + signal.SIGTERM
        assert os.listdir(tmp) == []
        assert not Path(f"/proc/{driver_pid}").exists()
        assert not Path(f"/proc/{foreign_pid}").exists()
    finally:
        runner.kill()
        runner.wait()


def test_only_tokens_that_a_tree_shows_are_numbered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wording of a message, and an entry that is on its way out, may differ between ports."""
    first, second = (f"20261219T143012Z-481920-anytok00000{n}" for n in range(2))
    normalizer = run_conformance._Normalizer()  # pyright: ignore[reportPrivateUsage]
    assert normalizer.norm_message(f"cannot rename stage-{first}") == "cannot rename stage-<TOKEN>"
    (tmp_path / f"owner-{second}.json").touch()

    def listdir(_path: Path) -> list[str]:
        # Windows still lists an entry whose deletion is pending.
        return [f"owner-{first}.json", f"owner-{second}.json"]

    monkeypatch.setattr(os, "listdir", listdir)
    tree = run_conformance.capture_normalized_tree(tmp_path, normalizer)
    assert list(tree) == ["owner-<TOKEN_1>.json"]
    assert normalizer.norm_message(f"held by {second}") == "held by <TOKEN_1>"
