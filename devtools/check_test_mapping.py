#!/usr/bin/env python3
"""
Verify that every Python reference test has a cross-language disposition.

A test in `PYTHON_TEST_FILES` is either the `python_test` of one fault in
`conformance/faults/catalog.json`, or has one row in
`conformance/test-mapping/test-mapping.json` that names what covers it in the ports. Only
those judgements are stored. The test inventory, the fault rows, the active languages, and
whether a test needs native coverage are derived from the sources on every run, so there is
nothing to refresh.

The ports' tests are found by a text search that ignores comments and the contents of strings.
It sees a test that is missing, renamed, commented out, or switched off by one of the usual
means. It cannot see a test that starts and then returns early, for example on one platform,
nor a file that the configuration of a test runner leaves out. It also does not see a test
that is registered only under a condition, a test or handler table that nothing calls, or a
Rust `cfg` that is never true. Reviewers must look for those.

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
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from conformance.run_conformance import SCENARIO_FILES, load_scenarios  # noqa: E402

PYTHON_TEST_FILES = (
    "python/tests/test_xflock.py",
    "python/tests/test_tier5_hardening.py",
    "python/tests/test_v03_f02.py",
    "python/tests/test_v03_ergonomics.py",
)

# A port is active, and must account for every `native` row, once its manifest exists.
LANG_MANIFESTS = {"typescript": "typescript/package.json", "rust": "rust/Cargo.toml"}

# Where a port keeps the tests that `native` may name.
NATIVE_TEST_FILE_RES = {
    "typescript": re.compile(r"typescript/tests/.+\.test\.ts"),
    "rust": re.compile(r"rust/(?:src|tests)/.+\.rs"),
}
PORT_SUFFIXES = {
    "typescript": frozenset({".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs"}),
    "rust": frozenset({".rs"}),
}
NOT_PORT_SOURCES = frozenset({"node_modules", "dist", "coverage", "target"})

FAULT_SOURCES = {
    "typescript": ("typescript/tests", "fault_*.ts"),
    "rust": ("rust/src/locking", "fault_tests.rs"),
}
# A handler table is known by its type: `Record<string, FaultHandler> = {` in TypeScript, and
# `[(&str, FaultHandler)]` followed by `&[` in Rust.
HANDLER_TABLE_RES = {
    "typescript": re.compile(r"\bRecord<\s*string\s*,\s*FaultHandler\s*>[^={;]*=\s*\{"),
    "rust": re.compile(r"\(\s*&(?:'static\s+)?str\s*,\s*FaultHandler\s*,?\s*\)[^;]*?&\s*\["),
}
# Brackets, and an entry whose key is the only string literal in the match.
HANDLER_ENTRY_RES = {
    "typescript": re.compile(r"(?P<key>(['\"`])\s*\2)\s*:|[\[({]|[\])}]"),
    "rust": re.compile(r"\(\s*(?P<key>\"\s*\")\s*,|[\[({]|[\])}]"),
}

# The modules a test may use, beside `xflock._protocol`, and still be a test of pure Layer 0,
# where vectors alone can prove something. Anything else that it imports takes it above.
LAYER0_MODULES = frozenset({"json", "math", "pytest", "re", "typing"})
IMPURE_BUILTINS = frozenset({"__import__", "eval", "exec", "open"})

ROW_FIELDS = frozenset({"covered_by", "native", "excluded"})
XF_ID_RE = re.compile(r"\bXF-[A-Z]+-[0-9]+\b")

COMMENT_OR_LITERAL_RES = {
    "typescript": re.compile(
        r"""
        //[^\n]* | /\*.*?\*/
        | (?P<str>"(?:\\.|[^"\\\n])*" | '(?:\\.|[^'\\\n])*' | `(?:\\.|[^`\\])*`)
        | (?<=[(,=:!&|?\[{};])\s*/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/  # RegExp
        """,
        re.DOTALL | re.VERBOSE,
    ),
    "rust": re.compile(
        r"""
        //[^\n]* | /\*(?:[^*/]|\*(?!/)|/(?!\*)|/\*.*?\*/)*\*/
        | (?P<str>\bb?r(?P<hashes>\#*)".*?"(?P=hashes) | "(?:\\.|[^"\\])*")
        | '(?:\\(?:x..|u\{\w+\}|.)|[^'\\])'
        """,
        re.DOTALL | re.VERBOSE,
    ),
}

_OFF = r"(?:skip|only|todo|skipIf|runIf|fails)"
SWITCHED_OFF_RES = {
    "typescript": re.compile(
        rf"\.\s*{_OFF}\b"  # it.skip, however it is called or passed on
        rf"|\b{_OFF}\s*:|[{{,]\s*{_OFF}\s*(?=[,}}])"  # { skip: true }, { skip }
        r"|\bx(?:it|test|describe)\b"
    ),
    "rust": re.compile(r"#\s*!?\s*\[[^\]]*\bignore\b"),
}
TS_ELEMENT_RE = re.compile(r"\[\s*(?P<key>(['\"`])\s*\2)\s*\]")
RUST_CFG_RE = re.compile(r"#\s*!?\s*\[\s*cfg\s*\((?P<predicate>[^\]]*)\]")
# The attributes of a test, of a module or macro call that may hold tests, or of a whole file.
RUST_TEST_ATTRIBUTES_RE = re.compile(
    r"(?:#\s*\[[^\]]*\]\s*)+(?=(?:pub\b(?:\s*\([^)]*\))?\s*)?mod\b|\w+\s*!)"
    r"|(?:#\s*\[[^\]]*\]\s*)*#\s*\[\s*test\s*\](?:\s*#\s*\[[^\]]*\])*"
    r"|#\s*!\s*\[[^\]]*\]"
)
# Conditions made of these words hold on some CI leg. Add a feature once a leg enables it.
RUST_CFG_WORDS = frozenset({"all", "any", "linux", "macos", "target_os", "test", "unix", "windows"})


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


def _import_origins(tree: ast.Module) -> dict[str, set[str]]:
    """Map each name that an import binds anywhere in the file to what it can stand for."""
    origins: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                package = alias.name.partition(".")[0]
                origins.setdefault(alias.asname or package, set()).add(
                    alias.name if alias.asname else package
                )
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                origin = f"{'.' * node.level}{node.module or ''}.{alias.name}"
                origins.setdefault(alias.asname or alias.name, set()).add(origin)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            match node.value:
                # `ml: Any = importlib.import_module("xflock.locking")`
                case ast.Call(
                    func=ast.Attribute(attr="import_module"), args=[ast.Constant(value=str(module))]
                ):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        if isinstance(target, ast.Name):
                            origins.setdefault(target.id, set()).add(module)
                case _:
                    pass
    return origins


def _is_layer0(origin: str) -> bool:
    return (
        origin == "xflock._protocol"
        or origin.startswith("xflock._protocol.")
        or origin.partition(".")[0] in LAYER0_MODULES
    )


def _used_names(node: ast.AST) -> set[str]:
    return {sub.id for sub in ast.walk(node) if isinstance(sub, ast.Name)}


def _uses_fixtures(test: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Whether the test has a parameter that no `parametrize` fills in."""
    filled: set[str] = set()
    for sub in (sub for decorator in test.decorator_list for sub in ast.walk(decorator)):
        match sub:
            case ast.Call(func=ast.Attribute(attr="parametrize"), args=[names, *_]):
                for const in ast.walk(names):
                    if isinstance(const, ast.Constant):
                        filled.update(name.strip() for name in str(const.value).split(","))
            case _:
                pass
    return not {arg.arg for arg in ast.walk(test.args) if isinstance(arg, ast.arg)} <= filled


def discover_python_tests(root: Path, errors: list[str]) -> dict[str, PythonTest]:
    """
    Find every `test_*` function, and whether it leaves Layer 0.

    It does if it takes a fixture, or if it or a helper it uses, however many helpers deep, uses
    anything that the file imports from outside `xflock._protocol` and `LAYER0_MODULES`.
    """
    tests: dict[str, PythonTest] = {}
    for rel_file in PYTHON_TEST_FILES:
        tree = ast.parse((root / rel_file).read_text(encoding="utf-8"), filename=rel_file)
        origins = _import_origins(tree)
        above = IMPURE_BUILTINS | {
            name for name, stands_for in origins.items() if not all(map(_is_layer0, stands_for))
        }
        helpers: dict[str, set[str]] = {}
        for stmt in tree.body:
            is_def = isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            for sub in [stmt] if is_def else ast.walk(stmt):
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    helpers.setdefault(sub.name, set()).update(_used_names(sub))
                elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                    if sub.id not in origins:
                        helpers.setdefault(sub.id, set()).update(_used_names(stmt))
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
            tests[node.name] = PythonTest(
                rel_file, _uses_fixtures(node) or not reached.isdisjoint(above)
            )
    return tests


def _load_references(root: Path) -> set[str]:
    """Every valid `covered_by` value: scenarios, whole vector files, and vector cases."""
    scenarios = load_scenarios(root / rel_file for rel_file in SCENARIO_FILES)
    refs = {f"scenario:{scenario['id']}" for scenario in scenarios}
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


def _blank(text: str, lang: str) -> str:
    """
    Replace comments, and what is between the quotes of a string, by spaces.

    Every other character keeps its offset, so a literal can be read from `text` itself.
    """

    def blank(match: re.Match[str]) -> str:
        spaces = re.sub(r"[^\n]", " ", match.group())
        if match.group("str") is None:
            return spaces
        quote = '"' if lang == "rust" else match.group()[-1]
        return f"{quote}{spaces[1:-1]}{quote}"

    return COMMENT_OR_LITERAL_RES[lang].sub(blank, text)


def _native_test_exists(root: Path, lang: str, ref: object) -> bool:
    """Whether the named file of that port defines a test with that name."""
    rel_file, _, name = str(ref).partition("::")
    path = root / rel_file
    if (
        not name
        or ".." in Path(rel_file).parts
        or not NATIVE_TEST_FILE_RES[lang].fullmatch(rel_file)
    ):
        return False
    if not path.is_file():
        return False
    text = path.read_text(encoding="utf-8")
    code = _blank(text, lang)
    if lang == "rust":
        # Other attributes may stand between `#[test]` and the function.
        test = rf"#\s*\[\s*test\s*\](?:\s*#\s*\[[^\]]*\])*\s*fn\s+{re.escape(name)}\s*\("
        return re.search(test, code) is not None
    call = (
        r"(?<![\w.$])(?:it|test)(?:\s*\.\s*each\s*\([^;]*?\))?\s*\(\s*(?P<title>(['\"`])\s*\2)\s*,"
    )
    return any(_literal(text, match, "title") == name for match in re.finditer(call, code))


def _literal(text: str, match: re.Match[str], group: str) -> str:
    return text[match.start(group) + 1 : match.end(group) - 1]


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


def _handled_faults(text: str, lang: str) -> set[str]:
    """The keys of every handler table in a source file."""
    code = _blank(text, lang)
    handled: set[str] = set()
    for table in HANDLER_TABLE_RES[lang].finditer(code):
        depth = 1
        for token in HANDLER_ENTRY_RES[lang].finditer(code, table.end()):
            if depth == 1 and token.group("key") is not None:
                handled.add(_literal(text, token, "key"))
            brackets = re.sub(r"[^\[({\])}]", "", token.group())
            depth += sum(1 if bracket in "[({" else -1 for bracket in brackets)
            if depth == 0:
                break
    return handled


def _check_fault_handlers(root: Path, lang: str, faults: dict[str, str], errors: list[str]) -> None:
    rel_dir, pattern = FAULT_SOURCES[lang]
    handled: set[str] = set()
    for path in (root / rel_dir).glob(pattern):
        handled |= _handled_faults(path.read_text(encoding="utf-8"), lang)
    missing = [fault_id for fault_id in faults if fault_id not in handled]
    if missing:
        errors.append(f"{rel_dir}/{pattern}: no handler for catalog faults {missing}.")


def _switched_off(text: str, lang: str) -> Iterator[tuple[int, str]]:
    """The offset and the source of everything that keeps a test from running."""
    code = _blank(text, lang)
    for match in SWITCHED_OFF_RES[lang].finditer(code):
        yield match.start(), match.group()
    if lang == "typescript":
        for match in TS_ELEMENT_RE.finditer(code):
            if re.fullmatch(_OFF, _literal(text, match, "key")):
                yield match.start(), text[slice(*match.span())]
    else:
        for attributes in RUST_TEST_ATTRIBUTES_RE.finditer(code):
            for match in RUST_CFG_RE.finditer(code, *attributes.span()):
                start, end = match.span("predicate")
                words = set(re.findall(r"\w+", text[start:end]))
                if not words <= RUST_CFG_WORDS or re.search(r"\(\s*\)", code[start:end]):
                    yield match.start(), text[slice(*match.span())]


def _check_switched_off_tests(root: Path, lang: str, errors: list[str]) -> None:
    for path in sorted((root / lang).rglob("*")):
        rel_path = path.relative_to(root)
        if path.suffix not in PORT_SUFFIXES[lang] or not NOT_PORT_SOURCES.isdisjoint(
            rel_path.parts
        ):
            continue
        text = path.read_text(encoding="utf-8")
        for start, source in _switched_off(text, lang):
            line = text.count("\n", 0, start) + 1
            errors.append(f"{rel_path.as_posix()}:{line}: test switched off by {source!r}.")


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
