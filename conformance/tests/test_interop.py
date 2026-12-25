"""Tests for the interop overlap oracle: a pass must rest on real contention."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

CONFORMANCE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = CONFORMANCE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from conformance import interop, parity_classes  # noqa: E402
from conformance.run_conformance import DriverSpec, leftovers  # noqa: E402


@pytest.fixture
def python_driver() -> DriverSpec:
    argv = (sys.executable, str(REPO_ROOT / "python" / "tests" / "conformance_driver.py"))
    return DriverSpec(name="python", argv=argv, raw=" ".join(argv))


def test_a_surface_without_process_times_must_not_judge_a_holder(
    python_driver: DriverSpec, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    here = f"python@{sys.platform}"
    rust = DriverSpec(name="rust", argv=("rust",), raw="rust")
    assert interop.state_of_live_holder(python_driver, rust) == "running"

    lock = tmp_path / "crash.lock"
    proc, event = interop._start_hold(python_driver, lock)  # pyright: ignore[reportPrivateUsage]
    interop._kill_hold(proc, int(event["pid"]))  # pyright: ignore[reportPrivateUsage]
    monkeypatch.setattr(parity_classes, "_WITHOUT_PROCESS_TIMES", frozenset({here}))
    assert interop.state_of_live_holder(python_driver, rust) == "unknown"
    assert interop.state_of_live_holder(rust, python_driver) == "unknown"
    with pytest.raises(AssertionError, match="'holder_state': 'dead'"):
        interop.expect_dead_holder("python->python", python_driver, lock, str(event["token"]))

    monkeypatch.undo()
    interop.expect_dead_holder("python->python", python_driver, lock, str(event["token"]))
    assert leftovers(tmp_path) == []


_REFUSED = {"error_kind": "timeout", "holder_state": "unknown", "holder_token": "T"}
_ANSWERS_WITHOUT_JUDGEMENT = [
    ("acquire", "false", 1, _REFUSED),
    ("acquire", "true", 1, _REFUSED),
    ("release", "T", 0, {"released": True}),
    ("acquire", "true", 0, {"ok": True, "released": True}),
]


@pytest.mark.parametrize(
    ("index", "rc", "change"),
    [
        (None, 0, {}),
        (0, 0, {}),
        (0, 1, {"error_kind": "io_error"}),
        (0, 1, {"holder_state": "dead"}),
        (0, 1, {"holder_token": "other"}),
        # It took the lock of a holder that it cannot judge, or somebody else's.
        (1, 0, {"ok": True}),
        (1, 1, {"holder_state": "contended"}),
        (1, 1, {"holder_token": "other"}),
        (2, 1, {}),
        (2, 0, {"released": False}),
        (3, 1, {}),
        (3, 0, {"released": False}),
    ],
)
def test_a_port_that_cannot_judge_must_leave_a_dead_holder_to_an_operator(
    monkeypatch: pytest.MonkeyPatch, index: int | None, rc: int, change: dict[str, Any]
) -> None:
    monkeypatch.setattr(parity_classes, "_WITHOUT_PROCESS_TIMES", {f"ts@{sys.platform}"})
    driver = DriverSpec(name="ts", argv=("ts",), raw="ts")
    calls = iter(enumerate(_ANSWERS_WITHOUT_JUDGEMENT))

    def answer(_driver: DriverSpec, args: list[str]) -> tuple[int, dict[str, Any]]:
        number, (command, argument, usual_rc, usual) = next(calls)
        assert args[0] == command and argument in args
        return (rc, usual | change) if number == index else (usual_rc, usual)

    monkeypatch.setattr(interop, "run_driver_json", answer)
    if index is None:
        interop.expect_dead_holder("py->ts", driver, Path("a.lock"), "T")
        assert next(calls, None) is None
    else:
        with pytest.raises(AssertionError, match="py->ts"):
            interop.expect_dead_holder("py->ts", driver, Path("a.lock"), "T")


def test_count_contended_counts_each_ordered_cross_language_pair() -> None:
    drivers = [DriverSpec(name=name, argv=(name,), raw=name) for name in ("python", "rust")]
    holders = {"t-py": "python", "t-rs": "rust"}
    refusals = [("t-py", "rust"), ("t-py", "rust"), ("t-py", "python"), ("t-unknown", "rust")]
    assert interop.count_contended(drivers, holders, refusals) == {
        ("python", "rust"): 2,
        ("rust", "python"): 0,
    }


def test_the_oracle_reports_the_contention_it_saw(python_driver: DriverSpec) -> None:
    result = interop.run_overlap_oracle([python_driver], holds_per_worker=3)
    assert result.exit_code == 0, result
    assert result.contended["python->python"] >= interop.MIN_CONTENDED_PER_PAIR


def test_the_oracle_fails_without_enough_contention(
    python_driver: DriverSpec, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(interop, "MIN_CONTENDED_PER_PAIR", 1000)
    monkeypatch.setattr(interop, "MAX_HOLDS_FACTOR", 1)
    result = interop.run_overlap_oracle([python_driver], holds_per_worker=1)
    assert (result.overlaps, result.completed_holds) == (0, 4)
    assert result.exit_code == 1
    assert result.error == "a pair contended fewer than 1000 times"


def test_the_broken_lock_probe_uses_the_timing_of_the_real_run(
    python_driver: DriverSpec, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    real_oracle = interop.run_overlap_oracle

    def record(drivers: list[DriverSpec], **kwargs: Any) -> interop.InteropOverlapResult:
        calls.append(kwargs)
        return real_oracle(drivers, **kwargs)

    def skip_pair_matrix(*_args: object, **_kwargs: object) -> dict[str, Any]:
        return {}

    monkeypatch.setattr(interop, "run_overlap_oracle", record)
    monkeypatch.setattr(interop, "run_pair_matrix", skip_pair_matrix)
    driver_arg = f"--driver=python={python_driver.raw}"
    assert interop.main([driver_arg]) == 0
    assert interop.main([driver_arg, "--self-test-broken-lock"]) == 0
    real, probe = calls
    assert (real.pop("broken_lock"), probe.pop("broken_lock")) == (False, True)
    assert real == probe
