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
    """
    An ID that no vector, scenario, or fault cites is uncovered, whatever the ledger says, or a
    scenario file that the runner does not read.
    """
    for source in sorted((REPO_ROOT / "conformance").glob("*/*.json")):
        target = tmp_path / source.relative_to(REPO_ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        text = source.read_text(encoding="utf-8").replace("XF-LIV-03", "XF-LIV-01")
        target.write_text(text, encoding="utf-8")
    (tmp_path / "conformance/scenarios/not_run.json").write_text(
        '{"scenarios": [{"id": "x", "spec_ids": ["XF-LIV-03"]}]}', encoding="utf-8"
    )
    monkeypatch.setattr(check_spec_coverage, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(check_spec_coverage, "VECTORS_DIR", tmp_path / "conformance/vectors")
    catalog = tmp_path / "conformance/faults/catalog.json"
    monkeypatch.setattr(check_spec_coverage, "FAULT_CATALOG_PATH", catalog)

    errors, _report = check_spec_coverage.check_spec_coverage()
    assert errors == [
        "Uncovered normative requirement XF-LIV-03: no vector, scenario, or fault cites it."
    ]
