"""Tests for the hand-worked goldens that `devtools/generate_vectors.py` must reproduce."""

from __future__ import annotations

import hashlib
import json
import re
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

GENERIC = _protocol._GENERIC_HOST_NAMES
WITHOUT_NEL = re.compile(
    r"[\x00-\x1f\x7f-\x84\x86-\x9f\ud800-\udfff\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]"
)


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


@pytest.mark.parametrize(
    ("name", "value", "case"),
    [
        ("_MAX_OWNER_BYTES", 1_048_576, "rec-invalid-65537-bytes-oversized"),
        ("_MAX_OWNER_BYTES", 65_535, "rec-valid-exact-65536-bytes"),
        ("_LINUX_MACHINE_ID_RE", re.compile(rb"^[0-9a-fA-F]{32}$"), "linux-mid-invalid-uppercase"),
        ("_MACOS_MNT_LOCAL", 0x4000, "macos-fs-apfs-local"),
        ("_MAX_START_TICKS", 2**64 - 2, "rec-valid-ticks-u64-max"),
        ("_FORBIDDEN_TEXT_RE", WITHOUT_NEL, "text-forbid-c1-nel-0085"),
        *[
            ("_GENERIC_HOST_NAMES", GENERIC - {name}, f"s1-earlier-boot-rejected-generic-{suffix}")
            for name, suffix in (
                ("localhost.localdomain", "localhost-localdomain"),
                ("localhost6", "localhost6"),
                ("localhost6.localdomain6", "localhost6-localdomain6"),
            )
        ],
    ],
)
def test_a_changed_limit_in_the_python_reference_stops_the_generator(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
    value: object,
    case: str,
) -> None:
    monkeypatch.setattr(_protocol, name, value)
    assert generate_vectors.main(["--output-dir", str(tmp_path)]) == 1
    assert list(tmp_path.iterdir()) == []
    assert f"GOLDEN: {case}: expected" in capsys.readouterr().err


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
            {"id": "one", "spec_ids": ["XF-A-01"], "input": 1, "expected": True},
            {"id": "two", "spec_ids": ["XF-A-02"], "input": 2, "expected_verdict": "dead"},
        ],
    }
}
SHA_ONE = hashlib.sha256(b'{"id": "one", "input": 1}').hexdigest()
SHA_TWO = hashlib.sha256(b'{"id": "two", "input": 2}').hexdigest()
GOLDENS: list[dict[str, Any]] = [
    {"file": "a.json", "case": "one", "input_sha256": SHA_ONE, "expected": True, "why": "w"},
    {"file": "a.json", "case": "two", "input_sha256": SHA_TWO, "expected": "dead", "why": "w"},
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
        (
            [{**GOLDENS[0], "input_sha256": SHA_TWO}, GOLDENS[1]],
            [
                "GOLDEN: one: the input is not the one that the expectation was worked out for "
                f"(input_sha256 is now {SHA_ONE})"
            ],
        ),
    ],
    ids=["match", "uncovered-spec-id", "missing-case", "wrong-file", "strict-types", "input"],
)
def test_check_goldens(goldens: list[dict[str, Any]], expected: list[str]) -> None:
    assert generate_vectors.check_goldens(VECTORS, goldens) == expected


def test_every_golden_says_why() -> None:
    goldens = json.loads(generate_vectors.GOLDENS_PATH.read_text(encoding="utf-8"))["goldens"]
    assert [g["case"] for g in goldens if not g["why"].strip()] == []
    assert len({g["case"] for g in goldens}) == len(goldens)
