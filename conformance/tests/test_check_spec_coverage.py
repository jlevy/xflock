"""Tests for `devtools/check_spec_coverage.py` on a copy of the real conformance artifacts."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from devtools import check_spec_coverage  # noqa: E402


def test_spec_coverage_counts_only_executable_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An ID that no vector, scenario, or fault cites is uncovered, whatever the ledger says."""
    for constant, rel_path in (
        ("VECTORS_DIR", "conformance/vectors"),
        ("SCENARIOS_DIR", "conformance/scenarios"),
        ("FAULT_CATALOG_PATH", "conformance/faults/catalog.json"),
    ):
        source, copy = REPO_ROOT / rel_path, tmp_path / rel_path
        for path in sorted(source.glob("*.json")) if source.is_dir() else [source]:
            target = copy / path.name if source.is_dir() else copy
            target.parent.mkdir(parents=True, exist_ok=True)
            text = path.read_text(encoding="utf-8").replace("XF-LIV-03", "XF-LIV-01")
            target.write_text(text, encoding="utf-8")
        monkeypatch.setattr(check_spec_coverage, constant, copy)

    errors, _report = check_spec_coverage.check_spec_coverage()
    assert errors == [
        "Uncovered normative requirement XF-LIV-03: no vector, scenario, or fault cites it."
    ]
