#!/usr/bin/env python3
"""
Verify that every Python reference test has a cross-language disposition.

A test in `PYTHON_TEST_FILES` is either the `python_test` of one fault in
`conformance/faults/catalog.json`, or has one row in
`conformance/test-mapping/test-mapping.json` that names what covers it in the ports. Only
those judgements are stored. The test inventory, the fault rows, the active languages, and
whether a test needs native coverage are derived from the sources on every run, so there is
nothing to refresh.

Zero third-party dependencies (Python stdlib only).
"""

from __future__ import annotations

import ast
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any, NamedTuple, cast

REPO_ROOT = Path(__file__).resolve().parent.parent

PYTHON_TEST_FILES = ("python/tests/test_xflock.py",)

# A port is active, and must account for every `native` row, once its manifest exists.
LANG_MANIFESTS = {"typescript": "typescript/package.json", "rust": "rust/Cargo.toml"}
FAULT_SOURCES = {
    "typescript": ("typescript/tests", "fault_*.ts"),
    "rust": ("rust/src/locking", "fault_tests.rs"),
}

# Using any of these names takes a test above pure Layer 0, where vectors alone prove nothing.
ABOVE_LAYER0_NAMES = frozenset(
    {
        "acquire_xflock",
        "release_xflock",
        "xflock",
        "XfLock",
        "_fs",
        "_liveness",
        "locking",
        "monkeypatch",
        "tmp_path",
    }
)

ROW_FIELDS = frozenset({"covered_by", "native", "excluded"})
XF_ID_RE = re.compile(r"\bXF-[A-Z]+-[0-9]+\b")
SWITCHED_OFF_RES = {
    "typescript": re.compile(
        r"\.(?:skip|only|todo|skipIf|runIf|fails)(?:\.\w+)*[(`]|\bx(?:it|test|describe)[(`]"
    ),
    "rust": re.compile(r"#\[(?:ignore\b|cfg_attr\([^\]]*\bignore\b)"),
}


class PythonTest(NamedTuple):
    file: str
    above_layer0: bool


def _load_json(path: Path) -> dict[str, Any]:
    """Load a JSON object and reject duplicate keys, which would silently drop a row."""

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, val in pairs:
            if key in out:
                raise ValueError(f"duplicate key {key!r}")
            out[key] = val
        return out

    doc: object = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if not isinstance(doc, dict):
        raise ValueError("expected a JSON object")
    return cast("dict[str, Any]", doc)


def _dicts(val: object) -> list[dict[str, Any]]:
    items = cast("list[object]", val) if isinstance(val, list) else []
    return [cast("dict[str, Any]", item) for item in items if isinstance(item, dict)]


def _used_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            names.add(sub.id)
        elif isinstance(sub, ast.Attribute):
            names.add(sub.attr)
        elif isinstance(sub, ast.arg):
            names.add(sub.arg)
        elif isinstance(sub, ast.alias):
            names.update(sub.name.split("."))
    return names


def discover_python_tests(root: Path, errors: list[str]) -> dict[str, PythonTest]:
    """Find every `test_*` function, and whether it or a helper it uses leaves Layer 0."""
    tests: dict[str, PythonTest] = {}
    for rel_file in PYTHON_TEST_FILES:
        tree = ast.parse((root / rel_file).read_text(encoding="utf-8"), filename=rel_file)
        helpers = {
            node.name: _used_names(node)
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        }
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not node.name.startswith("test_"):
                continue
            if node.name in tests:
                errors.append(f"{rel_file}:{node.lineno}: duplicate test name {node.name!r}.")
            reached = _used_names(node)
            pending = list(reached)
            while pending:
                new = helpers.get(pending.pop(), set()) - reached
                reached |= new
                pending.extend(new)
            tests[node.name] = PythonTest(rel_file, not reached.isdisjoint(ABOVE_LAYER0_NAMES))
    return tests


def _load_references(root: Path) -> set[str]:
    """Every valid `covered_by` value: scenarios, whole vector files, and vector cases."""
    refs: set[str] = set()
    for path in sorted((root / "conformance" / "scenarios").glob("*.json")):
        refs.update(f"scenario:{item['id']}" for item in _dicts(_load_json(path).get("scenarios")))
    for path in sorted((root / "conformance" / "vectors").glob("*.json")):
        refs.add(f"vector:{path.stem}")
        for val in _load_json(path).values():
            refs.update(f"vector:{path.stem}:{item['id']}" for item in _dicts(val))
    return refs


def check_catalog(root: Path, tests: dict[str, PythonTest], errors: list[str]) -> dict[str, str]:
    """Return `{fault_id: python_test}` for the well-formed part of the fault catalog."""
    path = root / "conformance" / "faults" / "catalog.json"
    spec_text = (root / "docs" / "xflock-spec.md").read_text(encoding="utf-8")
    valid_spec_ids = set(XF_ID_RE.findall(spec_text))
    faults: dict[str, str] = {}
    try:
        entries = _dicts(_load_json(path).get("faults"))
    except (OSError, ValueError) as exc:
        errors.append(f"catalog.json: {exc}")
        return faults
    if not entries:
        errors.append("catalog.json: no faults.")
    fault_of_test: dict[str, str] = {}
    for entry in entries:
        fault_id, test = str(entry.get("id")), str(entry.get("python_test"))
        if fault_id in faults:
            errors.append(f"fault {fault_id!r}: duplicate id.")
        if test not in tests:
            errors.append(f"fault {fault_id!r}: python_test {test!r} does not exist.")
        elif test in fault_of_test:
            errors.append(
                f"fault {fault_id!r}: {test!r} is already the test of {fault_of_test[test]!r}."
            )
        spec_ids = entry.get("spec_ids")
        if not isinstance(spec_ids, list) or not spec_ids:
            errors.append(f"fault {fault_id!r}: 'spec_ids' must be a non-empty list.")
        else:
            unknown = [
                sid for sid in cast("list[object]", spec_ids) if str(sid) not in valid_spec_ids
            ]
            if unknown:
                errors.append(
                    f"fault {fault_id!r}: spec IDs not in docs/xflock-spec.md: {unknown}."
                )
        faults[fault_id] = test
        fault_of_test.setdefault(test, fault_id)
    return faults


def _has_string_literal(text: str, value: str) -> bool:
    return any(f"{quote}{value}{quote}" in text for quote in "'\"`")


def _native_test_exists(root: Path, lang: str, ref: object) -> bool:
    """Text search: the named file of that port must define a test with that name."""
    rel_file, _, name = str(ref).partition("::")
    path = root / rel_file
    if not name or not path.is_relative_to(root / lang) or ".." in path.parts:
        return False
    if not path.is_file():
        return False
    text = path.read_text(encoding="utf-8")
    if lang == "rust":
        return f"fn {name}(" in text
    return _has_string_literal(text, name)


def _check_native(root: Path, active_langs: list[str], native: object) -> Iterator[str]:
    if not isinstance(native, dict):
        yield "'native' must be an object."
        return
    by_lang = cast("dict[str, object]", native)
    if set(by_lang) != set(active_langs):
        yield f"'native' covers {sorted(by_lang)}, but the active languages are {active_langs}."
    for lang, entry in by_lang.items():
        if lang not in LANG_MANIFESTS:
            continue
        if isinstance(entry, dict):
            exclusion = cast("dict[str, object]", entry)
            if set(exclusion) != {"excluded"}:
                yield f"native.{lang} must be a list of tests or {{'excluded': '<reason>'}}."
            elif not _is_reason(exclusion["excluded"]):
                yield f"native.{lang}: 'excluded' needs a reason."
        elif not isinstance(entry, list) or not entry:
            yield f"native.{lang} must be a non-empty list of tests, or an exclusion."
        else:
            for ref in cast("list[object]", entry):
                if not _native_test_exists(root, lang, ref):
                    yield f"native.{lang} test {ref!r} does not exist."


def _is_reason(val: object) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _check_row(
    root: Path, active_langs: list[str], known_refs: set[str], row: object, above_layer0: bool
) -> Iterator[str]:
    fields = cast("dict[str, object]", row) if isinstance(row, dict) else {}
    if not fields or not set(fields) <= ROW_FIELDS:
        yield f"a row is an object with fields from {sorted(ROW_FIELDS)}, got {row!r}."
        return
    if "excluded" in fields:
        if len(fields) > 1:
            yield "'excluded' cannot be combined with other fields."
        if not _is_reason(fields["excluded"]):
            yield "'excluded' needs a reason."
        return
    raw_refs = fields.get("covered_by", [])
    refs = (
        [str(ref) for ref in cast("list[object]", raw_refs)] if isinstance(raw_refs, list) else []
    )
    if "covered_by" in fields and not refs:
        yield "'covered_by' must be a non-empty list."
    for ref in refs:
        if ref not in known_refs:
            yield f"covered_by reference {ref!r} does not resolve."
    if "native" in fields:
        yield from _check_native(root, active_langs, fields["native"])
    elif above_layer0 and not any(ref.startswith("scenario:") for ref in refs):
        yield (
            "the test uses Layer 1 to 3, which no vector exercises: add a 'scenario:' "
            "reference or a 'native' entry."
        )


def _check_fault_handlers(root: Path, lang: str, faults: dict[str, str], errors: list[str]) -> None:
    rel_dir, pattern = FAULT_SOURCES[lang]
    text = "".join(p.read_text(encoding="utf-8") for p in (root / rel_dir).glob(pattern))
    missing = [fault_id for fault_id in faults if not _has_string_literal(text, fault_id)]
    if missing:
        errors.append(f"{rel_dir}/{pattern}: no handler for catalog faults {missing}.")


def _check_switched_off_tests(root: Path, lang: str, errors: list[str]) -> None:
    dirs = ("typescript/tests",) if lang == "typescript" else ("rust/src", "rust/tests")
    suffixes = {".rs"} if lang == "rust" else {".ts", ".mts", ".js", ".mjs"}
    for path in sorted(p for d in dirs for p in (root / d).rglob("*") if p.suffix in suffixes):
        text = path.read_text(encoding="utf-8")
        for match in SWITCHED_OFF_RES[lang].finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            rel_file = path.relative_to(root).as_posix()
            errors.append(f"{rel_file}:{line}: test switched off by {match.group()!r}.")


def check_mapping(root: Path = REPO_ROOT) -> tuple[list[str], str]:
    """Return the errors found and a one-line summary."""
    errors: list[str] = []
    tests = discover_python_tests(root, errors)
    faults = check_catalog(root, tests, errors)
    active_langs = [lang for lang, manifest in LANG_MANIFESTS.items() if (root / manifest).exists()]

    rows: dict[str, object] = {}
    try:
        doc = _load_json(root / "conformance" / "test-mapping" / "test-mapping.json")
        if doc.get("schema_version") != 2 or set(doc) != {"schema_version", "tests"}:
            raise ValueError("expected exactly 'schema_version': 2 and 'tests'")
        if not isinstance(doc["tests"], dict):
            raise ValueError("'tests' must be an object")
        rows = cast("dict[str, object]", doc["tests"])
    except (OSError, ValueError) as exc:
        errors.append(f"test-mapping.json: {exc}.")

    fault_tests = set(faults.values())
    for name, test in tests.items():
        if name not in rows and name not in fault_tests:
            errors.append(
                f"{test.file}: {name} has no disposition: add a row to test-mapping.json, or a "
                "fault to catalog.json."
            )
    known_refs = _load_references(root)
    for name, row in rows.items():
        if name not in tests:
            errors.append(f"test-mapping.json: {name} is not a Python test.")
            continue
        if name in fault_tests:
            errors.append(f"test-mapping.json: {name} is already covered by a catalog fault.")
        problems = _check_row(root, active_langs, known_refs, row, tests[name].above_layer0)
        errors.extend(f"test-mapping.json: {name}: {problem}" for problem in problems)

    for lang in active_langs:
        _check_fault_handlers(root, lang, faults, errors)
        _check_switched_off_tests(root, lang, errors)

    summary = (
        f"{len(tests)} Python tests ({len(faults)} catalog faults, {len(rows)} mapping rows); "
        f"active languages: {', '.join(active_langs) or 'none'}"
    )
    return errors, summary


def main() -> int:
    if len(sys.argv) > 1:
        print("usage: check_test_mapping.py (no arguments)", file=sys.stderr)
        return 2
    errors, summary = check_mapping()
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    if errors:
        return 1
    print(f"OK: {summary}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
