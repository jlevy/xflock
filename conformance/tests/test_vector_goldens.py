"""Tests for the hand-worked goldens that `devtools/generate_vectors.py` must reproduce."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path, PurePath, PureWindowsPath
from typing import Any

import pytest

from xflock import _protocol

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from devtools import generate_vectors  # noqa: E402


def test_a_bug_in_the_python_reference_cannot_become_an_expected_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regenerating after a rule was broken fails and writes no vector."""
    real = _protocol._evaluate_pid_probe

    def reuse_check_accepts_older_ticks(*args: Any, **kwargs: Any) -> Any:
        verdict = real(*args, **kwargs)
        return "verified" if verdict == "dead" and args[1].state == "alive" else verdict

    monkeypatch.setattr(_protocol, "_evaluate_pid_probe", reuse_check_accepts_older_ticks)
    assert generate_vectors.main(["--output-dir", str(tmp_path)]) == 1
    assert list(tmp_path.iterdir()) == []
    stderr = capsys.readouterr().err
    assert 'GOLDEN: s2b-linux-ticks-older-recycled-dead: expected "dead"' in stderr
    assert 'generated "verified"' in stderr


def test_a_reference_that_reads_a_windows_path_differently_stops_the_generator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The expected paths are written by hand, so the reference can only agree or fail."""
    real = _protocol._anchor_lock_path

    def loses_the_share(raw: str, *, cwd: Callable[[], str], win: bool) -> PurePath:
        path = real(raw, cwd=cwd, win=win)
        return PureWindowsPath("C:\\", *path.parts[1:]) if win else path

    monkeypatch.setattr(_protocol, "_anchor_lock_path", loses_the_share)
    with pytest.raises(ValueError, match="win-path-rooted-in-unc-dir: expected"):
        generate_vectors.main(["--output-dir", str(tmp_path)])
    assert list(tmp_path.iterdir()) == []


VECTORS: dict[str, dict[str, Any]] = {
    "a.json": {
        "domain": "a",
        "cases": [
            {"id": "one", "spec_ids": ["XF-A-01"], "expected": True},
            {"id": "two", "spec_ids": ["XF-A-02"], "expected_verdict": "dead"},
        ],
    }
}
GOLDENS: list[dict[str, Any]] = [
    {"file": "a.json", "case": "one", "expected": True, "why": "w"},
    {"file": "a.json", "case": "two", "expected": "dead", "why": "w"},
]


@pytest.mark.parametrize(
    ("goldens", "expected"),
    [
        (GOLDENS, []),
        (GOLDENS[:1], ["GOLDEN: no golden case for XF-A-02"]),
        (
            [*GOLDENS, {**GOLDENS[0], "case": "gone"}],
            ["GOLDEN: a.json has no case 'gone'"],
        ),
        (
            [*GOLDENS, {**GOLDENS[0], "file": "b.json"}],
            ["GOLDEN: b.json has no case 'one'"],
        ),
        (
            [{**GOLDENS[0], "expected": 1}, GOLDENS[1]],
            ["GOLDEN: one: expected 1 (w), generated true"],
        ),
    ],
    ids=["match", "uncovered-spec-id", "missing-case", "wrong-file", "strict-types"],
)
def test_check_goldens(goldens: list[dict[str, Any]], expected: list[str]) -> None:
    assert generate_vectors.check_goldens(VECTORS, goldens) == expected


def test_every_golden_says_why() -> None:
    goldens = json.loads(generate_vectors.GOLDENS_PATH.read_text(encoding="utf-8"))["goldens"]
    assert [g["case"] for g in goldens if not g["why"].strip()] == []
    assert len({g["case"] for g in goldens}) == len(goldens)
