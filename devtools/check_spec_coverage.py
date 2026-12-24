#!/usr/bin/env python3
"""
Verify 100% top-down spec coverage of all normative `XF-*` requirement IDs in
`docs/xflock-spec.md` across Tier 1 vectors, Tier 2 scenarios (when present),
Tier 3 fault catalog, and residual test mapping.

Zero third-party dependencies (Python stdlib only).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = REPO_ROOT / "docs" / "xflock-spec.md"
VECTORS_DIR = REPO_ROOT / "conformance" / "vectors"
SCENARIOS_DIR = REPO_ROOT / "conformance" / "scenarios"
FAULT_CATALOG_PATH = REPO_ROOT / "conformance" / "faults" / "catalog.json"
TEST_MAPPING_PATH = REPO_ROOT / "conformance" / "test-mapping" / "test-mapping.json"

XF_ID_RE = re.compile(r"\bXF-[A-Z]+-[0-9]+\b")


def _as_dict(obj: object) -> dict[str, Any] | None:
    return cast("dict[str, Any]", obj) if isinstance(obj, dict) else None


def _as_list(obj: object) -> list[Any] | None:
    return cast("list[Any]", obj) if isinstance(obj, list) else None


@dataclass
class _CoverageBucket:
    vectors: list[str] = field(default_factory=list)
    scenarios: list[str] = field(default_factory=list)
    faults: list[str] = field(default_factory=list)
    mappings: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.vectors) + len(self.scenarios) + len(self.faults) + len(self.mappings)


def parse_spec_ids(spec_path: Path = SPEC_PATH) -> list[str]:
    text = spec_path.read_text(encoding="utf-8")
    return sorted(set(XF_ID_RE.findall(text)))


def _record_spec_ids(
    *,
    raw_spec_ids: object,
    label: str,
    tier: str,
    require_non_empty: bool,
    valid_ids: set[str],
    coverage: dict[str, _CoverageBucket],
    errors: list[str],
) -> None:
    if not isinstance(raw_spec_ids, list):
        errors.append(f"{label}: 'spec_ids' must be a list.")
        return
    spec_list = cast("list[object]", raw_spec_ids)
    if require_non_empty and len(spec_list) == 0:
        errors.append(f"{label}: 'spec_ids' must not be empty.")
        return
    for raw_sid in spec_list:
        if not isinstance(raw_sid, str) or raw_sid not in valid_ids:
            errors.append(f"{label}: unknown spec_id {raw_sid!r} (not in docs/xflock-spec.md).")
            continue
        bucket = coverage[raw_sid]
        if tier == "vector":
            bucket.vectors.append(label)
        elif tier == "scenario":
            bucket.scenarios.append(label)
        elif tier == "fault":
            bucket.faults.append(label)
        elif tier == "mapping":
            bucket.mappings.append(label)


def _scan_vectors(
    valid_ids: set[str], coverage: dict[str, _CoverageBucket], errors: list[str]
) -> int:
    count = 0
    if not VECTORS_DIR.is_dir():
        errors.append(f"Missing vectors directory: {VECTORS_DIR.relative_to(REPO_ROOT)}")
        return 0
    vector_files = sorted(VECTORS_DIR.glob("*.json"))
    if not vector_files:
        errors.append(f"No vector JSON files found in {VECTORS_DIR.relative_to(REPO_ROOT)}")
        return 0
    for path in vector_files:
        doc = _as_dict(json.loads(path.read_text(encoding="utf-8")))
        if doc is None:
            errors.append(f"{path.relative_to(REPO_ROOT)}: expected JSON object.")
            continue
        for key, val in doc.items():
            val_list = _as_list(val)
            if val_list is None:
                continue
            for idx, raw_item in enumerate(val_list):
                item = _as_dict(raw_item)
                if item is None:
                    continue
                case_id = item.get("id", f"{key}[{idx}]")
                label = f"{path.stem}:{case_id}"
                _record_spec_ids(
                    raw_spec_ids=item.get("spec_ids"),
                    label=label,
                    tier="vector",
                    require_non_empty=True,
                    valid_ids=valid_ids,
                    coverage=coverage,
                    errors=errors,
                )
                count += 1
    return count


def _scan_scenarios(
    valid_ids: set[str], coverage: dict[str, _CoverageBucket], errors: list[str]
) -> int:
    if not SCENARIOS_DIR.is_dir():
        errors.append(f"Missing scenarios directory: {SCENARIOS_DIR}")
        return 0
    scenario_files = sorted(SCENARIOS_DIR.glob("*.json"))
    if not scenario_files:
        errors.append(f"No scenario JSON files found in {SCENARIOS_DIR}")
        return 0
    count = 0
    for path in scenario_files:
        raw_doc: object = json.loads(path.read_text(encoding="utf-8"))
        items: list[dict[str, Any]] = []
        doc = _as_dict(raw_doc)
        if doc is not None:
            nested = _as_list(doc.get("scenarios"))
            if nested is not None:
                items = [d for x in nested if (d := _as_dict(x)) is not None]
            else:
                items = [doc]
        else:
            raw_list = _as_list(raw_doc)
            if raw_list is not None:
                items = [d for x in raw_list if (d := _as_dict(x)) is not None]
        for idx, item in enumerate(items):
            sc_id = item.get("id", f"{path.stem}[{idx}]")
            _record_spec_ids(
                raw_spec_ids=item.get("spec_ids"),
                label=f"scenario:{sc_id}",
                tier="scenario",
                require_non_empty=True,
                valid_ids=valid_ids,
                coverage=coverage,
                errors=errors,
            )
            count += 1
    if count == 0:
        errors.append(f"No scenario definitions found in {SCENARIOS_DIR}")
    return count


def _scan_faults(
    valid_ids: set[str], coverage: dict[str, _CoverageBucket], errors: list[str]
) -> int:
    if not FAULT_CATALOG_PATH.is_file():
        errors.append(f"Missing fault catalog: {FAULT_CATALOG_PATH.relative_to(REPO_ROOT)}")
        return 0
    doc = _as_dict(json.loads(FAULT_CATALOG_PATH.read_text(encoding="utf-8")))
    faults = _as_list(doc.get("faults")) if doc is not None else None
    if not faults:
        errors.append("Fault catalog has no faults.")
        return 0
    count = 0
    for raw_item in faults:
        item = _as_dict(raw_item)
        if item is None:
            continue
        fid = item.get("id", "<unknown>")
        _record_spec_ids(
            raw_spec_ids=item.get("spec_ids"),
            label=f"fault:{fid}",
            tier="fault",
            require_non_empty=True,
            valid_ids=valid_ids,
            coverage=coverage,
            errors=errors,
        )
        count += 1
    return count


def _scan_test_mapping(
    valid_ids: set[str], coverage: dict[str, _CoverageBucket], errors: list[str]
) -> int:
    if not TEST_MAPPING_PATH.is_file():
        errors.append(f"Missing test mapping: {TEST_MAPPING_PATH.relative_to(REPO_ROOT)}")
        return 0
    doc = _as_dict(json.loads(TEST_MAPPING_PATH.read_text(encoding="utf-8")))
    mappings = _as_list(doc.get("mappings")) if doc is not None else None
    if not mappings:
        errors.append("test-mapping.json has no mappings.")
        return 0
    count = 0
    for raw_item in mappings:
        item = _as_dict(raw_item)
        if item is None:
            continue
        py_test = item.get("python_test", "<unknown>")
        disp = item.get("disposition")
        _record_spec_ids(
            raw_spec_ids=item.get("spec_ids"),
            label=f"mapping:{py_test}",
            tier="mapping",
            require_non_empty=(disp != "excluded"),
            valid_ids=valid_ids,
            coverage=coverage,
            errors=errors,
        )
        count += 1
    return count


def check_spec_coverage() -> tuple[list[str], dict[str, Any]]:
    spec_ids = parse_spec_ids()
    errors: list[str] = []
    if not spec_ids:
        errors.append(f"No XF-* requirement IDs found in {SPEC_PATH.relative_to(REPO_ROOT)}")
        return errors, {}

    valid_set = set(spec_ids)
    coverage = {sid: _CoverageBucket() for sid in spec_ids}

    vector_count = _scan_vectors(valid_set, coverage, errors)
    scenario_count = _scan_scenarios(valid_set, coverage, errors)
    fault_count = _scan_faults(valid_set, coverage, errors)
    mapping_count = _scan_test_mapping(valid_set, coverage, errors)

    uncovered = [sid for sid in spec_ids if coverage[sid].total == 0]
    for sid in uncovered:
        errors.append(f"Uncovered normative requirement {sid}: 0 mapped tests/artifacts.")

    report = {
        "spec_id_count": len(spec_ids),
        "covered_count": len(spec_ids) - len(uncovered),
        "uncovered_ids": uncovered,
        "scanned": {
            "vector_cases": vector_count,
            "scenarios": scenario_count,
            "faults": fault_count,
            "test_mappings": mapping_count,
        },
        "per_id": {
            sid: {
                "vectors": len(coverage[sid].vectors),
                "scenarios": len(coverage[sid].scenarios),
                "faults": len(coverage[sid].faults),
                "mappings": len(coverage[sid].mappings),
                "total": coverage[sid].total,
            }
            for sid in spec_ids
        },
    }
    return errors, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify every XF-* normative spec ID in docs/xflock-spec.md has test coverage."
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print per-XF-ID coverage counts across vectors, scenarios, faults, and mappings.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit the coverage summary as JSON.",
    )
    args = parser.parse_args(argv)

    errors, report = check_spec_coverage()
    if args.as_json:
        print(json.dumps({"ok": not errors, "errors": errors, "report": report}, indent=2))
        return 1 if errors else 0

    if args.verbose and report:
        print(
            f"{'Spec ID':<12} {'Vectors':>8} {'Scenarios':>10} {'Faults':>7} {'Mappings':>9} {'Total':>7}"
        )
        print("-" * 58)
        for sid, counts in report["per_id"].items():
            print(
                f"{sid:<12} {counts['vectors']:>8} {counts['scenarios']:>10} "
                f"{counts['faults']:>7} {counts['mappings']:>9} {counts['total']:>7}"
            )
        print()

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    scanned = report["scanned"]
    print(
        f"OK: {report['covered_count']}/{report['spec_id_count']} XF-* spec IDs covered "
        f"(vectors={scanned['vector_cases']}, scenarios={scanned['scenarios']}, "
        f"faults={scanned['faults']}, test_mappings={scanned['test_mappings']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
