#!/usr/bin/env python3
"""
Auto-discover Python (AST), Rust (static source scan), and TypeScript (Vitest list) tests
and verify `conformance/test-mapping/test-mapping.json` against all conformance artifacts.

Zero third-party dependencies (Python stdlib only).
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = REPO_ROOT / "docs" / "xflock-spec.md"
PYTHON_TEST_FILE = REPO_ROOT / "python" / "tests" / "test_xflock.py"
VECTORS_DIR = REPO_ROOT / "conformance" / "vectors"
SCENARIOS_DIR = REPO_ROOT / "conformance" / "scenarios"
FAULT_CATALOG_PATH = REPO_ROOT / "conformance" / "faults" / "catalog.json"
MAPPING_DIR = REPO_ROOT / "conformance" / "test-mapping"
PYTHON_TESTS_MANIFEST = MAPPING_DIR / "python-tests.json"
RUST_TESTS_MANIFEST = MAPPING_DIR / "rust-tests.json"
TS_TESTS_MANIFEST = MAPPING_DIR / "ts-tests.json"
TEST_MAPPING_PATH = MAPPING_DIR / "test-mapping.json"

VALID_DISPOSITIONS = frozenset({"shared", "mapped", "excluded"})
VALID_TIERS = frozenset(
    {"tier1_vector", "tier2_scenario", "tier3_fault", "native_mapped", "python_excluded"}
)
VALID_TARGET_STATUSES = frozenset({"shared", "mapped", "excluded", "missing"})
VALID_REF_KINDS = frozenset({"vector", "scenario", "fault"})
VALID_LANGS = ("rust", "typescript")
KEBAB_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
XF_ID_RE = re.compile(r"\bXF-[A-Z]+-[0-9]+\b")


def _as_dict(obj: object) -> dict[str, Any] | None:
    return cast("dict[str, Any]", obj) if isinstance(obj, dict) else None


def _as_list(obj: object) -> list[Any] | None:
    return cast("list[Any]", obj) if isinstance(obj, list) else None


def _load_spec_ids() -> set[str]:
    text = SPEC_PATH.read_text(encoding="utf-8")
    return set(XF_ID_RE.findall(text))


def _decorator_is_parametrize(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute) and target.attr == "parametrize":
        return True
    return isinstance(target, ast.Name) and target.id == "parametrize"


def discover_python_tests(test_file: Path = PYTHON_TEST_FILE) -> list[dict[str, Any]]:
    """Discover all `def test_*` functions in `python/tests/test_xflock.py` via AST."""
    source = test_file.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(test_file))
    rel_file = test_file.relative_to(REPO_ROOT).as_posix()
    discovered: list[dict[str, Any]] = []

    def _record(node: ast.FunctionDef | ast.AsyncFunctionDef, prefix: str = "") -> None:
        name = f"{prefix}{node.name}" if prefix else node.name
        doc = (ast.get_docstring(node) or "").strip()
        summary = doc.splitlines()[0].strip() if doc else ""
        arg_names = {a.arg for a in node.args.args}
        uses_mp = "monkeypatch" in arg_names
        if not uses_mp:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and sub.id == "monkeypatch":
                    uses_mp = True
                    break
        discovered.append(
            {
                "name": name,
                "file": rel_file,
                "parametrized": any(_decorator_is_parametrize(d) for d in node.decorator_list),
                "uses_monkeypatch": uses_mp,
                "summary": summary,
            }
        )

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith(
            "test_"
        ):
            _record(node)
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            for child in node.body:
                if isinstance(
                    child, (ast.FunctionDef, ast.AsyncFunctionDef)
                ) and child.name.startswith("test_"):
                    _record(child, prefix=f"{node.name}.")

    return discovered


def _strip_rust_literals_and_comments(line: str, in_block_comment: bool) -> tuple[str, bool]:
    """Strip Rust string/char literals and comments from a line before counting braces."""
    out: list[str] = []
    i = 0
    n = len(line)
    in_str = False
    while i < n:
        if in_block_comment:
            if line[i : i + 2] == "*/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_str:
            if line[i] == "\\" and i + 1 < n:
                i += 2
            elif line[i] == '"':
                in_str = False
                i += 1
            else:
                i += 1
            continue
        if line[i : i + 2] == "//":
            break
        if line[i : i + 2] == "/*":
            in_block_comment = True
            i += 2
            continue
        if line[i] == '"':
            in_str = True
            i += 1
            continue
        # Skip single-character literals like `'{'` or `'\''` (without swallowing lifetimes like `'a`).
        if line[i] == "'" and i + 2 < n:
            if line[i + 1] == "\\" and i + 3 < n and line[i + 3] == "'":
                i += 4
                continue
            if line[i + 1] != "'" and line[i + 2] == "'":
                i += 3
                continue
        out.append(line[i])
        i += 1
    return "".join(out), in_block_comment


def discover_rust_tests(rust_root: Path | None = None) -> list[dict[str, Any]]:
    """
    Statically scan `rust/src/**/*.rs` and `rust/tests/**/*.rs` for `#[test]`,
    `#[tokio::test]`, and `proptest!` tests, preserving `#[cfg(...)]` target gates so
    Windows/macOS tests are not lost when scanning on Linux CI.
    """
    root = rust_root or (REPO_ROOT / "rust")
    if not root.is_dir():
        return []

    test_attr_re = re.compile(r"#\[(?:(?:tokio|rstest)::)?test(?:\([^\)]*\))?\]")
    cfg_attr_re = re.compile(r"#\[(cfg\([^\]]*\))\]")
    mod_re = re.compile(r"^\s*(?:pub(?:\([^\)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
    fn_re = re.compile(
        r"^\s*(?:pub(?:\([^\)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("
    )

    results: list[dict[str, Any]] = []
    scan_dirs = [d for d in (root / "src", root / "tests") if d.is_dir()]
    rs_files = sorted(p for d in scan_dirs for p in d.rglob("*.rs"))

    for rs_path in rs_files:
        rel_file = rs_path.relative_to(REPO_ROOT).as_posix()
        lines = rs_path.read_text(encoding="utf-8").splitlines()
        brace_depth = 0
        in_block_comment = False
        # Stack of (mod_name, entry_brace_depth, cfg_gates)
        mod_stack: list[tuple[str, int, list[str]]] = []
        pending_cfgs: list[str] = []
        pending_attr_buf: list[str] = []
        saw_test_attr = False
        in_proptest = False
        proptest_depth = 0

        for line in lines:
            code_line, in_block_comment = _strip_rust_literals_and_comments(line, in_block_comment)
            stripped = code_line.strip()
            if not stripped:
                continue

            if pending_attr_buf:
                pending_attr_buf.append(stripped)
                joined = " ".join(pending_attr_buf)
                if "]" in stripped:
                    pending_attr_buf.clear()
                    for cfg_match in cfg_attr_re.finditer(joined):
                        pending_cfgs.append(cfg_match.group(1))
                    if test_attr_re.search(joined):
                        saw_test_attr = True
                continue

            if stripped.startswith("#[") and "]" not in stripped:
                pending_attr_buf.append(stripped)
                continue

            if "proptest!" in stripped and "{" in stripped:
                in_proptest = True
                proptest_depth = brace_depth + 1

            for cfg_match in cfg_attr_re.finditer(stripped):
                pending_cfgs.append(cfg_match.group(1))

            if test_attr_re.search(stripped):
                saw_test_attr = True

            mod_match = mod_re.match(code_line)
            if mod_match is not None:
                mod_name = mod_match.group(1)
                mod_stack.append((mod_name, brace_depth + 1, list(pending_cfgs)))
                pending_cfgs.clear()
                saw_test_attr = False

            fn_match = fn_re.match(code_line)
            if fn_match is not None:
                fn_name = fn_match.group(1)
                if saw_test_attr:
                    mod_path = "::".join(m[0] for m in mod_stack)
                    all_cfgs = [c for m in mod_stack for c in m[2]] + list(pending_cfgs)
                    results.append(
                        {
                            "name": fn_name,
                            "file": rel_file,
                            "module_path": mod_path,
                            "cfg_gates": all_cfgs,
                            "proptest": in_proptest,
                        }
                    )
                saw_test_attr = False
                pending_cfgs.clear()
            elif stripped and not stripped.startswith("#[") and not mod_match:
                if not stripped.startswith("proptest!"):
                    pending_cfgs.clear()

            brace_depth += code_line.count("{") - code_line.count("}")
            while mod_stack and brace_depth < mod_stack[-1][1]:
                mod_stack.pop()
            if in_proptest and brace_depth < proptest_depth:
                in_proptest = False

    return results


def discover_ts_tests(ts_root: Path | None = None) -> list[dict[str, Any]]:
    """Discover TypeScript tests via `vitest list --json` in `typescript/`."""
    root = ts_root or (REPO_ROOT / "typescript")
    if not root.is_dir():
        return []

    res = subprocess.run(
        ["pnpm", "exec", "vitest", "list", "--json"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"vitest list --json failed (exit {res.returncode}): {res.stderr.strip()}"
        )
    raw = _as_list(json.loads(res.stdout))
    entries: list[dict[str, Any]] = []
    if raw is not None:
        for raw_item in raw:
            item = _as_dict(raw_item)
            if item is None:
                continue
            file_str = str(item.get("file", ""))
            file_path = Path(file_str)
            if file_path.is_absolute():
                try:
                    file_str = file_path.relative_to(REPO_ROOT).as_posix()
                except ValueError:
                    file_str = file_path.as_posix()
            name = str(item.get("name", ""))
            entries.append({"name": name, "file": file_str})
    entries.sort(key=lambda e: (e["file"], e["name"]))
    return entries


def _write_manifest(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def _load_vector_index() -> dict[str, set[str]]:
    """Map each vector file stem (e.g. `tokens`) to its set of case IDs."""
    index: dict[str, set[str]] = {}
    if not VECTORS_DIR.is_dir():
        return index
    for path in sorted(VECTORS_DIR.glob("*.json")):
        doc = _as_dict(json.loads(path.read_text(encoding="utf-8")))
        case_ids: set[str] = set()
        if doc is not None:
            for val in doc.values():
                val_list = _as_list(val)
                if val_list is not None:
                    for raw_item in val_list:
                        item = _as_dict(raw_item)
                        if item is not None and isinstance(item.get("id"), str):
                            case_ids.add(cast("str", item["id"]))
        index[path.stem] = case_ids
    return index


def _load_scenario_ids() -> set[str] | None:
    """
    Return discovered Tier 2 scenario IDs from `conformance/scenarios/*.json`,
    or `None` if `conformance/scenarios/` does not exist or contains no JSON files yet.
    """
    if not SCENARIOS_DIR.is_dir():
        return None
    json_files = sorted(SCENARIOS_DIR.glob("*.json"))
    if not json_files:
        return None
    ids: set[str] = set()
    for path in json_files:
        raw_doc: object = json.loads(path.read_text(encoding="utf-8"))
        doc = _as_dict(raw_doc)
        if doc is not None:
            if isinstance(doc.get("id"), str) and doc["id"]:
                ids.add(cast("str", doc["id"]))
            else:
                nested = _as_list(doc.get("scenarios"))
                if nested is not None:
                    for raw_item in nested:
                        item = _as_dict(raw_item)
                        if item is not None and isinstance(item.get("id"), str):
                            ids.add(cast("str", item["id"]))
                else:
                    ids.add(path.stem)
        else:
            raw_list = _as_list(raw_doc)
            if raw_list is not None:
                for raw_item in raw_list:
                    item = _as_dict(raw_item)
                    if item is not None and isinstance(item.get("id"), str):
                        ids.add(cast("str", item["id"]))
    return ids


def _load_fault_catalog(errors: list[str] | None = None) -> dict[str, str]:
    """Return `{fault_id: python_test}` from `conformance/faults/catalog.json`."""
    if not FAULT_CATALOG_PATH.is_file():
        if errors is not None:
            errors.append(f"Missing fault catalog: {FAULT_CATALOG_PATH}")
        return {}
    doc = _as_dict(json.loads(FAULT_CATALOG_PATH.read_text(encoding="utf-8")))
    faults = _as_list(doc.get("faults")) if doc is not None else None
    if doc is None or faults is None:
        if errors is not None:
            errors.append(f"Invalid fault catalog structure: {FAULT_CATALOG_PATH}")
        return {}
    declared_count = doc.get("fault_count")
    if errors is not None and declared_count != len(faults):
        errors.append(
            f"Fault catalog fault_count ({declared_count!r}) != len(faults) ({len(faults)})."
        )
    out: dict[str, str] = {}
    for raw_item in faults:
        item = _as_dict(raw_item)
        if item is not None and "id" in item and "python_test" in item:
            fid = str(item["id"])
            if fid in out and errors is not None:
                errors.append(f"Duplicate fault catalog id {fid!r}.")
            out[fid] = str(item["python_test"])
    return out


def _load_target_test_index(lang: str) -> set[tuple[str, str]] | None:
    manifest_path = RUST_TESTS_MANIFEST if lang == "rust" else TS_TESTS_MANIFEST
    if not manifest_path.is_file():
        return None
    doc = _as_dict(json.loads(manifest_path.read_text(encoding="utf-8")))
    tests = _as_list(doc.get("tests")) if doc is not None else None
    if tests is None:
        return set()
    out: set[tuple[str, str]] = set()
    for raw_item in tests:
        item = _as_dict(raw_item)
        if item is not None and "file" in item and "name" in item:
            out.add((str(item["file"]), str(item["name"])))
    return out


def _build_python_manifest_payload(tests: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "source_file": PYTHON_TEST_FILE.relative_to(REPO_ROOT).as_posix(),
        "test_count": len(tests),
        "tests": tests,
    }


def check_mapping(active_langs: list[str]) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    valid_spec_ids = _load_spec_ids()
    live_py_tests = discover_python_tests()
    live_py_by_name = {t["name"]: t for t in live_py_tests}

    if not PYTHON_TESTS_MANIFEST.is_file():
        errors.append(
            f"Missing {PYTHON_TESTS_MANIFEST.relative_to(REPO_ROOT)} (run --refresh-python)."
        )
    else:
        recorded_py = _as_dict(json.loads(PYTHON_TESTS_MANIFEST.read_text(encoding="utf-8")))
        expected_py = _build_python_manifest_payload(live_py_tests)
        if recorded_py != expected_py:
            rec_tests = _as_list(recorded_py.get("tests")) if recorded_py is not None else []
            rec_names = {
                str(d["name"])
                for t in (rec_tests or [])
                if (d := _as_dict(t)) is not None and "name" in d
            }
            live_names = set(live_py_by_name)
            added = sorted(live_names - rec_names)
            removed = sorted(rec_names - live_names)
            if added:
                errors.append(f"python-tests.json missing newly added tests: {added}")
            if removed:
                errors.append(f"python-tests.json has stale removed tests: {removed}")
            if not added and not removed:
                errors.append(
                    "python-tests.json metadata drifted from python/tests/test_xflock.py "
                    "(run `python devtools/check_test_mapping.py --refresh-python`)."
                )

    if not TEST_MAPPING_PATH.is_file():
        errors.append(f"Missing {TEST_MAPPING_PATH.relative_to(REPO_ROOT)}.")
        return errors, {}

    mapping_doc = _as_dict(json.loads(TEST_MAPPING_PATH.read_text(encoding="utf-8")))
    raw_entries = _as_list(mapping_doc.get("mappings")) if mapping_doc is not None else None
    if raw_entries is None:
        errors.append("test-mapping.json missing top-level 'mappings' list.")
        return errors, {}

    vector_index = _load_vector_index()
    scenario_ids = _load_scenario_ids()
    if not scenario_ids:
        errors.append(
            f"Missing or empty scenarios directory: {SCENARIOS_DIR.relative_to(REPO_ROOT)}."
        )
    fault_catalog = _load_fault_catalog(errors)

    target_indices: dict[str, set[tuple[str, str]]] = {}
    for lang in active_langs:
        idx = _load_target_test_index(lang)
        if idx is None or not idx:
            errors.append(f"Active language {lang!r} requires non-empty discovered test manifest.")
        else:
            target_indices[lang] = idx

    seen_py: set[str] = set()
    referenced_faults: set[str] = set()
    disposition_counts: dict[str, int] = {"shared": 0, "mapped": 0, "excluded": 0}
    tier_counts: dict[str, int] = {t: 0 for t in sorted(VALID_TIERS)}
    target_status_counts: dict[str, dict[str, int]] = {
        lang: {s: 0 for s in sorted(VALID_TARGET_STATUSES)} for lang in VALID_LANGS
    }

    for entry_obj in raw_entries:
        entry = _as_dict(entry_obj)
        if entry is None:
            errors.append("Non-object entry in test-mapping.json mappings.")
            continue
        py_name = entry.get("python_test")
        if not isinstance(py_name, str) or not py_name:
            errors.append(f"Mapping entry missing string 'python_test': {entry!r}")
            continue
        if py_name in seen_py:
            errors.append(f"Duplicate mapping entry for {py_name!r}.")
            continue
        seen_py.add(py_name)

        if py_name not in live_py_by_name:
            errors.append(f"Stale mapping entry for non-existent Python test {py_name!r}.")

        disp = entry.get("disposition")
        if not isinstance(disp, str) or disp not in VALID_DISPOSITIONS:
            errors.append(f"{py_name}: invalid disposition {disp!r}.")
        else:
            disposition_counts[disp] += 1

        tier = entry.get("tier")
        if not isinstance(tier, str) or tier not in VALID_TIERS:
            errors.append(f"{py_name}: invalid tier {tier!r}.")
        else:
            tier_counts[tier] += 1

        spec_ids = _as_list(entry.get("spec_ids"))
        if spec_ids is None:
            errors.append(f"{py_name}: 'spec_ids' must be a list.")
        else:
            if disp != "excluded" and len(spec_ids) == 0:
                errors.append(f"{py_name}: non-excluded test must declare at least one spec_id.")
            for sid in spec_ids:
                if not isinstance(sid, str) or sid not in valid_spec_ids:
                    errors.append(f"{py_name}: unknown spec_id {sid!r}.")

        raw_refs = entry.get("conformance_refs", [])
        refs = _as_list(raw_refs)
        if refs is None:
            errors.append(f"{py_name}: 'conformance_refs' must be a list.")
            refs = []
        if disp == "shared" and len(refs) == 0:
            errors.append(f"{py_name}: shared test must declare at least one conformance_ref.")

        for raw_ref_obj in refs:
            ref_obj = _as_dict(raw_ref_obj)
            if ref_obj is None:
                errors.append(f"{py_name}: conformance_ref must be an object.")
                continue
            kind = ref_obj.get("kind")
            ref_val = ref_obj.get("ref")
            if kind not in VALID_REF_KINDS or not isinstance(ref_val, str) or not ref_val:
                errors.append(f"{py_name}: invalid conformance_ref {ref_obj!r}.")
                continue
            if kind == "vector":
                if ":" in ref_val:
                    stem, case_id = ref_val.split(":", 1)
                    if stem not in vector_index:
                        errors.append(f"{py_name}: unknown vector domain {stem!r}.")
                    elif case_id not in vector_index[stem]:
                        errors.append(f"{py_name}: unknown vector case {ref_val!r}.")
                else:
                    stem = ref_val.removesuffix(".json")
                    if stem not in vector_index or not vector_index[stem]:
                        errors.append(f"{py_name}: unknown or empty vector file {ref_val!r}.")
            elif kind == "fault":
                if ref_val not in fault_catalog:
                    errors.append(f"{py_name}: unknown fault catalog id {ref_val!r}.")
                else:
                    referenced_faults.add(ref_val)
                    if fault_catalog[ref_val] != py_name:
                        errors.append(
                            f"{py_name}: fault {ref_val!r} points to {fault_catalog[ref_val]!r}."
                        )
            elif kind == "scenario":
                if not KEBAB_ID_RE.fullmatch(ref_val):
                    errors.append(f"{py_name}: invalid scenario id format {ref_val!r}.")
                elif scenario_ids is not None and ref_val not in scenario_ids:
                    errors.append(
                        f"{py_name}: scenario id {ref_val!r} not found in conformance/scenarios/."
                    )

        targets = _as_dict(entry.get("targets"))
        if targets is None:
            errors.append(f"{py_name}: missing 'targets' object.")
            continue
        for lang in VALID_LANGS:
            t_info = _as_dict(targets.get(lang))
            if t_info is None:
                errors.append(f"{py_name}: missing target entry for {lang!r}.")
                continue
            status = t_info.get("status")
            if not isinstance(status, str) or status not in VALID_TARGET_STATUSES:
                errors.append(f"{py_name}: invalid {lang} status {status!r}.")
                continue
            target_status_counts[lang][status] += 1

            if status == "excluded":
                rationale = t_info.get("rationale")
                if not isinstance(rationale, str) or not rationale.strip():
                    errors.append(
                        f"{py_name}: excluded {lang} target requires non-empty rationale."
                    )
            elif status == "shared":
                if not refs:
                    errors.append(f"{py_name}: shared {lang} target requires conformance_refs.")
            elif status == "mapped":
                mapped_tests = _as_list(t_info.get("tests"))
                if not mapped_tests:
                    errors.append(f"{py_name}: mapped {lang} target requires non-empty 'tests'.")
                elif lang in target_indices:
                    for raw_mt in mapped_tests:
                        mt = _as_dict(raw_mt)
                        if mt is None:
                            errors.append(f"{py_name}: invalid mapped test ref {raw_mt!r}.")
                            continue
                        pair = (str(mt.get("file", "")), str(mt.get("name", "")))
                        if pair not in target_indices[lang]:
                            errors.append(
                                f"{py_name}: mapped {lang} test {pair} not found in manifest."
                            )
            elif status == "missing" and lang in active_langs:
                errors.append(
                    f"{py_name}: active language {lang!r} has status='missing' (must be shared, mapped, or excluded)."
                )

    unmapped_py = sorted(set(live_py_by_name) - seen_py)
    if unmapped_py:
        errors.append(f"Unmapped Python tests in test_xflock.py: {unmapped_py}")

    orphan_faults = sorted(set(fault_catalog) - referenced_faults)
    if orphan_faults:
        errors.append(f"Fault catalog entries not referenced in test-mapping.json: {orphan_faults}")

    summary = {
        "python_test_count": len(live_py_tests),
        "dispositions": disposition_counts,
        "tiers": tier_counts,
        "targets": target_status_counts,
        "scenarios_dir_present": scenario_ids is not None,
        "fault_catalog_count": len(fault_catalog),
        "active_langs": active_langs,
    }
    return errors, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Discover tests and verify cross-language residual test mapping."
    )
    parser.add_argument(
        "--refresh-python",
        action="store_true",
        help="Regenerate conformance/test-mapping/python-tests.json via AST scan.",
    )
    parser.add_argument(
        "--refresh-rust",
        action="store_true",
        help="Regenerate conformance/test-mapping/rust-tests.json via static Rust scan.",
    )
    parser.add_argument(
        "--refresh-ts",
        action="store_true",
        help="Regenerate conformance/test-mapping/ts-tests.json via vitest list --json.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify manifests, mapping completeness, and conformance_refs without writing files.",
    )
    parser.add_argument(
        "--active-langs",
        default="",
        help="Comma-separated active target languages (e.g. '', 'rust', 'rust,typescript').",
    )
    args = parser.parse_args(argv)

    did_refresh = False
    if args.refresh_python:
        py_tests = discover_python_tests()
        _write_manifest(PYTHON_TESTS_MANIFEST, _build_python_manifest_payload(py_tests))
        print(
            f"Wrote {PYTHON_TESTS_MANIFEST.relative_to(REPO_ROOT)} ({len(py_tests)} Python tests)."
        )
        did_refresh = True

    if args.refresh_rust:
        rust_tests = discover_rust_tests()
        _write_manifest(
            RUST_TESTS_MANIFEST,
            {"schema_version": 1, "test_count": len(rust_tests), "tests": rust_tests},
        )
        print(f"Wrote {RUST_TESTS_MANIFEST.relative_to(REPO_ROOT)} ({len(rust_tests)} Rust tests).")
        did_refresh = True

    if args.refresh_ts:
        ts_tests = discover_ts_tests()
        _write_manifest(
            TS_TESTS_MANIFEST,
            {"schema_version": 1, "test_count": len(ts_tests), "tests": ts_tests},
        )
        print(
            f"Wrote {TS_TESTS_MANIFEST.relative_to(REPO_ROOT)} ({len(ts_tests)} TypeScript tests)."
        )
        did_refresh = True

    if args.check or not did_refresh:
        active_langs = [lang.strip() for lang in args.active_langs.split(",") if lang.strip()]
        invalid_langs = [lang for lang in active_langs if lang not in VALID_LANGS]
        if invalid_langs:
            print(
                f"ERROR: invalid --active-langs value(s): {invalid_langs} "
                f"(expected subset of {list(VALID_LANGS)})",
                file=sys.stderr,
            )
            return 2

        errors, summary = check_mapping(active_langs)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1

        sc_note = (
            "scenarios verified on disk"
            if summary["scenarios_dir_present"]
            else "conformance/scenarios/ not yet present; scenario ID format verified"
        )
        print(
            f"OK: reconciled {summary['python_test_count']} Python tests "
            f"(shared={summary['dispositions']['shared']}, "
            f"mapped={summary['dispositions']['mapped']}, "
            f"excluded={summary['dispositions']['excluded']}; "
            f"faults={summary['fault_catalog_count']}; "
            f"active_langs={summary['active_langs']}; {sc_note})."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
