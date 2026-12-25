"""
Meta-tests for `conformance/diff_fuzz.py`.

Verifies:
1. Deterministic case generation across all 6 Layer 0 protocol families (`token`, `name`,
   `owner_json`, `hmac`, `proc_mount`, `rule6`) and seed sensitivity.
2. Small-batch 3-way Python <-> Rust <-> TypeScript differential parity (`--count 120`).
3. Exact comparison of floats.
4. Mandatory `--self-test-detect-divergence` negative probe and nonzero CLI exit on a
   synthetic 1-case divergence with exact `--seed`, `case_id`, and per-language outputs.
"""

from __future__ import annotations

import copy
import math
import subprocess
import sys
from pathlib import Path
from typing import Any

CONFORMANCE_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = CONFORMANCE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from conformance import diff_fuzz  # noqa: E402

_NO_PROCESS: dict[str, Any] = {"create_time": None}


def test_deterministic_generation_covers_all_six_families() -> None:
    cases_a = diff_fuzz.generate_cases(seed=20261224, count=120)
    cases_b = diff_fuzz.generate_cases(seed=20261224, count=120)
    cases_other = diff_fuzz.generate_cases(seed=99999, count=120)

    assert len(cases_a) == 120
    assert cases_a == cases_b
    assert cases_a != cases_other

    ids = [str(c["id"]) for c in cases_a]
    assert len(ids) == len(set(ids)), "case IDs must be unique"

    family_counts: dict[str, int] = {}
    for c in cases_a:
        fam = str(c["family"])
        family_counts[fam] = family_counts.get(fam, 0) + 1
    assert set(family_counts.keys()) == set(diff_fuzz.ALL_FAMILIES)
    for fam in diff_fuzz.ALL_FAMILIES:
        assert family_counts[fam] == 20


def _records(cases: list[dict[str, Any]], output: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"id": c["id"], "family": c["family"], "output": output} for c in cases]


def test_floats_are_compared_exactly() -> None:
    cases: list[dict[str, Any]] = [{"id": "0000:proc_mount", "family": "proc_mount", "input": {}}]

    def diverges(left: float, right: float) -> bool:
        per_lang = {
            "python": _records(cases, {"parsed": {"create_time": left}}),
            "rust": _records(cases, {"parsed": {"create_time": right}}),
        }
        return bool(diff_fuzz.compare_batches(cases, per_lang, ["python", "rust"]))

    # What Python and Rust once returned for the same 2**53 + 1 clock ticks.
    assert diverges(90073692547409.94, 90073692547409.92)
    assert diverges(1_700_000_000.25, math.nextafter(1_700_000_000.25, math.inf))
    assert diverges(1e-10, 0.0)
    assert diverges(math.nan, math.nan)
    assert diverges(math.inf, math.inf), "no language may report a non-finite number"
    # JSON writers spell a whole number or a zero in different ways.
    assert not diverges(1_700_000_000.0, 1_700_000_000)
    assert not diverges(-0.0, 0)


def test_float_divergence_of_one_unit_in_the_last_place_is_reported() -> None:
    cases = diff_fuzz.generate_cases(seed=20261224, count=1200)
    reference = diff_fuzz.evaluate_python_batch(cases)
    mutated = copy.deepcopy(reference)
    target = next(r for r in mutated if (r["output"].get("parsed") or _NO_PROCESS)["create_time"])
    parsed_out = target["output"]["parsed"]
    parsed_out["create_time"] = math.nextafter(parsed_out["create_time"], math.inf)
    divergences = diff_fuzz.compare_batches(
        cases, {"python": reference, "rust": mutated}, ["python", "rust"]
    )
    assert [d.case_id for d in divergences] == [target["id"]]


def test_proc_stat_arithmetic_stays_exact_in_every_language() -> None:
    """Above 2**53 the languages round a tick count differently, so no case may depend on it."""
    ticks_seen: set[int] = set()
    for seed in range(20):
        for case in diff_fuzz.generate_cases(seed=seed, count=1200):
            if case["input"].get("op") != "proc_stat":
                continue
            parsed = diff_fuzz.evaluate_python_case(case)["parsed"]
            if parsed is None or parsed["start_ticks_str"] is None:
                continue
            ticks = int(parsed["start_ticks_str"])
            ticks_seen.add(ticks)
            if parsed["create_time"] is not None:
                assert max(ticks, case["input"]["boot_time_s"], case["input"]["clk_tck"]) < 2**53
    assert max(ticks_seen) == 2**64 - 1, "large tick counts are still generated"


def test_three_way_small_batch_parity() -> None:
    rc = diff_fuzz.main(["--seed", "20261224", "--count", "120"])
    assert rc == 0


def test_self_test_detect_divergence_negative_probe() -> None:
    # 1. Self-test mode passes (exit 0) after confirming baseline + synthetic divergence detection.
    rc = diff_fuzz.main(["--seed", "20261224", "--count", "120", "--self-test-detect-divergence"])
    assert rc == 0

    # 2. Subprocess CLI probe: injecting a 1-case mutation exits nonzero and prints
    #    --seed, case_id, and per-language outputs.
    proc = subprocess.run(
        [
            sys.executable,
            str(CONFORMANCE_DIR / "diff_fuzz.py"),
            "--seed",
            "424242",
            "--count",
            "18",
            "--langs",
            "python,rust,typescript",
            "--inject-divergence",
            "rust",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "--seed 424242" in proc.stderr
    assert "0000:token" in proc.stderr
    assert "python:" in proc.stderr
    assert "rust:" in proc.stderr
    assert "typescript:" in proc.stderr
