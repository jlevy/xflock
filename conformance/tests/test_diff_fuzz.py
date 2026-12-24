"""
Meta-tests for `conformance/diff_fuzz.py`.

Verifies:
1. Deterministic case generation across all 6 Layer 0 protocol families (`token`, `name`,
   `owner_json`, `hmac`, `proc_mount`, `rule6`) and seed sensitivity.
2. Small-batch 3-way Python <-> Rust <-> TypeScript differential parity (`--count 120`).
3. Mandatory `--self-test-detect-divergence` negative probe and nonzero CLI exit on a
   synthetic 1-case divergence with exact `--seed`, `case_id`, and per-language outputs.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

CONFORMANCE_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = CONFORMANCE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from conformance import diff_fuzz  # noqa: E402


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
