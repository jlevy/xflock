"""
Tests for `devtools/check_test_mapping.py` on a small fixture repository with both ports
active.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from devtools import check_test_mapping  # noqa: E402

LEDGER = "conformance/test-mapping/test-mapping.json"
CATALOG = "conformance/faults/catalog.json"
PY_TESTS, PY_MORE_TESTS, *PY_EXTRA_TESTS = check_test_mapping.PYTHON_TEST_FILES
RUST_TESTS = "rust/tests/lock.rs"
RUST_FAULTS = "rust/src/locking/fault_tests.rs"
TS_TESTS = "typescript/tests/lock.test.ts"
TS_FAULTS = "typescript/tests/fault_handlers.ts"

GOOD_FILES: dict[str, str] = {
    "docs/xflock-spec.md": "[`XF-PUB-01`] and [`XF-RET-01`]\n",
    "typescript/package.json": "{}\n",
    "rust/Cargo.toml": "",
    PY_TESTS: """
import importlib
import os
from typing import cast

import pytest

from xflock import _protocol, acquire_xflock

ml = importlib.import_module("xflock.locking")

def _hold(path):
    return acquire_xflock(path)

def _hold_twice(path):
    return _hold(path), _hold(path)

def test_fault(tmp_path): ...
def test_scenario(tmp_path): ...
@pytest.mark.parametrize(("token", "valid"), [("x", False)])
def test_pure(token, valid): assert cast(bool, _protocol._is_valid_token(token)) is valid
def test_layer1(): _hold_twice("a.lock")
def test_python_only(tmp_path): ...
""",
    PY_MORE_TESTS: "def test_more(tmp_path): ...\n",
    **dict.fromkeys(PY_EXTRA_TESTS, ""),
    RUST_TESTS: "#[test]\n#[cfg(unix)]\n#[should_panic]\nfn holds_twice() {}\n",
    RUST_FAULTS: """
type FaultHandler = fn(&str);
static FAULTS: &[(&'static str, FaultHandler)] = &[
    ("lost-reply", |lock| check(lock, ')', &["// not a comment", "it's"])), // one
];
""",
    TS_TESTS: "it('holds \"a\" twice', () => {});\nit.each([1])(`holds %i times`, () => {});\n",
    TS_FAULTS: """
export const HANDLERS: Readonly<Record<string, FaultHandler>> = {
  "lost-reply": () => { check(/[/}"]/, "// not a comment", `${"it's"}`); }, // one
};
process.exit(1);
""",
}
GOOD_JSON: dict[str, dict[str, Any]] = {
    "conformance/vectors/tokens.json": {"domain": "tokens", "token_cases": [{"id": "tok-ok"}]},
    "conformance/scenarios/core_scenarios.json": {"scenarios": [{"id": "lifecycle"}]},
    CATALOG: {
        "faults": [{"id": "lost-reply", "python_test": "test_fault", "spec_ids": ["XF-PUB-01"]}]
    },
    LEDGER: {
        "schema_version": 2,
        "tests": {
            "test_scenario": {"covered_by": ["scenario:lifecycle"]},
            "test_pure": {"covered_by": ["vector:tokens", "vector:tokens:tok-ok"]},
            "test_layer1": {
                "covered_by": ["vector:tokens:tok-ok"],
                "native": {
                    "typescript": [f'{TS_TESTS}::holds "a" twice', f"{TS_TESTS}::holds %i times"],
                    "rust": [f"{RUST_TESTS}::holds_twice"],
                },
            },
            "test_python_only": {"excluded": "Python only."},
            "test_more": {"covered_by": ["scenario:lifecycle"]},
        },
    },
}


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    for rel_file, text in GOOD_FILES.items():
        _write(tmp_path, rel_file, text)
    for rel_file, doc in GOOD_JSON.items():
        _write(tmp_path, rel_file, json.dumps(doc))
    return tmp_path


def _write(root: Path, rel_file: str, text: str) -> None:
    path = root / rel_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _write_file(rel_file: str, text: str) -> Callable[[Path], None]:
    return lambda root: _write(root, rel_file, text)


def _all_of(*edits: Callable[[Path], None]) -> Callable[[Path], None]:
    def edit(root: Path) -> None:
        for one in edits:
            one(root)

    return edit


def _append(rel_file: str, text: str) -> Callable[[Path], None]:
    return lambda root: _write(root, rel_file, GOOD_FILES.get(rel_file, "") + text)


def _ledger(**rows: dict[str, Any] | None) -> Callable[[Path], None]:
    """Replace rows of the good ledger; `None` removes the row."""

    def edit(root: Path) -> None:
        tests = {**GOOD_JSON[LEDGER]["tests"], **rows}
        tests = {name: row for name, row in tests.items() if row is not None}
        _write(root, LEDGER, json.dumps({"schema_version": 2, "tests": tests}))

    return edit


def _catalog(*faults: tuple[str, str, list[str]]) -> Callable[[Path], None]:
    entries = [{"id": i, "python_test": test, "spec_ids": ids} for i, test, ids in faults]
    return lambda root: _write(root, CATALOG, json.dumps({"faults": entries}))


def _native(typescript: object, rust: object, text: str = "") -> Callable[[Path], None]:
    """Cite these native tests, and add `text` to the file of the first one that is not good."""

    def edit(root: Path) -> None:
        _ledger(test_layer1={"native": {"typescript": typescript, "rust": rust}})(root)
        if text:
            ref = next(refs for refs in (typescript, rust) if refs not in (TS_OK, RUST_OK))
            rel_file = cast("list[str]", ref)[0].partition("::")[0]
            _append(rel_file, text)(root)

    return edit


def _pure(source: str) -> Callable[[Path], None]:
    """Replace `test_pure`, the test that only vectors cover."""
    start = GOOD_FILES[PY_TESTS].index("@pytest.mark.parametrize")
    end = GOOD_FILES[PY_TESTS].index("def test_layer1")
    text = GOOD_FILES[PY_TESTS][:start] + source + GOOD_FILES[PY_TESTS][end:]
    return lambda root: _write(root, PY_TESTS, text)


RUST_OK = [f"{RUST_TESTS}::holds_twice"]
RUST_NEW = [f"{RUST_TESTS}::new"]
TS_OK = [f"{TS_TESTS}::holds %i times"]
TS_NEW = [f"{TS_TESTS}::new"]

TS_TABLE = "const HANDLERS: Record<string, FaultHandler> = { KEY\n};\n"
RUST_TABLE = "fn faults() -> &'static [(&'static str, FaultHandler)] {\n    &[KEY]\n}\n"

BAD_REPOS: list[tuple[str, Callable[[Path], None], str]] = [
    # Rule 1: the ledger loads and has exactly the schema 2 fields.
    ("missing-ledger", lambda root: (root / LEDGER).unlink(), "No such file"),
    ("not-json", lambda root: _write(root, LEDGER, "{"), "Expecting property name"),
    (
        "duplicate-key",
        lambda root: _write(root, LEDGER, '{"schema_version": 2, "tests": {}, "tests": {}}'),
        "duplicate key 'tests'",
    ),
    (
        "old-schema",
        lambda root: _write(root, LEDGER, '{"schema_version": 1, "tests": {}}'),
        "expected exactly 'schema_version': 2",
    ),
    (
        "unknown-top-level-field",
        lambda root: _write(root, LEDGER, '{"schema_version": 2, "tests": {}, "tiers": []}'),
        "expected exactly 'schema_version': 2",
    ),
    (
        "unknown-row-field",
        _ledger(test_pure={"covered_by": ["vector:tokens"], "spec_ids": ["XF-PUB-01"]}),
        "a row is an object with fields from",
    ),
    ("empty-row", _ledger(test_pure={}), "a row is an object with fields from"),
    ("empty-covered-by", _ledger(test_pure={"covered_by": []}), "must be a non-empty list"),
    (
        "excluded-with-other-field",
        _ledger(test_pure={"covered_by": ["vector:tokens"], "excluded": "why"}),
        "cannot be combined",
    ),
    # Rule 2: exactly one disposition per Python test.
    ("new-test", _append(PY_TESTS, "def test_new(): ...\n"), "test_new has no disposition"),
    (
        "new-test-in-class",
        _append(PY_TESTS, "class TestNew:\n    def test_new(self): ...\n"),
        "test_new has no disposition",
    ),
    ("duplicate-test", _append(PY_TESTS, "def test_pure(): ...\n"), "duplicate test name"),
    ("removed-row", _ledger(test_pure=None), "test_pure has no disposition"),
    ("stale-row", _ledger(test_gone={"excluded": "why"}), "test_gone is not a Python test"),
    (
        "row-and-fault",
        _ledger(test_fault={"covered_by": ["scenario:lifecycle"]}),
        "test_fault is already covered by a catalog fault",
    ),
    # Rule 3: references resolve.
    ("bad-scenario", _ledger(test_pure={"covered_by": ["scenario:gone"]}), "does not resolve"),
    (
        "scenario-in-a-file-that-is-not-run",
        _all_of(
            _write_file("conformance/scenarios/more.json", '{"scenarios": [{"id": "more"}]}'),
            _ledger(test_pure={"covered_by": ["scenario:more"]}),
        ),
        "'scenario:more' does not resolve",
    ),
    ("bad-vector-file", _ledger(test_pure={"covered_by": ["vector:gone"]}), "does not resolve"),
    ("bad-vector-case", _ledger(test_pure={"covered_by": ["vector:tokens:x"]}), "does not resolve"),
    ("bad-kind", _ledger(test_pure={"covered_by": ["fault:lost-reply"]}), "does not resolve"),
    # Rule 4: a vector does not cover a test that reaches above Layer 0, here two helpers deep.
    (
        "vector-only-layer1",
        _ledger(test_layer1={"covered_by": ["vector:tokens:tok-ok"]}),
        "test_layer1: the test uses Layer 1 to 3, which no vector exercises",
    ),
    (
        "vector-only-module-alias",
        _pure("def test_pure(): ml.LOCK_OWNER_FILE_PREFIX\n"),
        "test_pure: the test uses Layer 1 to 3",
    ),
    (
        "vector-only-global-from-module-alias",
        _pure("if True:\n    G = ml.poll\ndef test_pure(): G()\n"),
        "test_pure: the test uses Layer 1 to 3",
    ),
    (
        "vector-only-file-system-without-xflock",
        _pure("import tempfile\ndef test_pure(): os.listdir(tempfile.mkdtemp())\n"),
        "test_pure: the test uses Layer 1 to 3",
    ),
    (
        "vector-only-local-import",
        _pure("def test_pure():\n    import xflock._fs as f\n    f.x()\n"),
        "test_pure: the test uses Layer 1 to 3",
    ),
    (
        "vector-only-fixture",
        _pure("def test_pure(monkeypatch): ...\n"),
        "test_pure: the test uses Layer 1 to 3",
    ),
    (
        "vector-only-open",
        _pure("def test_pure(): open('x')\n"),
        "test_pure: the test uses Layer 1 to 3",
    ),
    # Rule 5: `native` names exactly the active languages.
    (
        "native-missing-language",
        _ledger(test_layer1={"native": {"rust": RUST_OK}}),
        "'native' covers ['rust'], but the active languages are ['typescript', 'rust']",
    ),
    (
        "native-unknown-language",
        _ledger(test_layer1={"native": {"typescript": TS_OK, "rust": RUST_OK, "go": ["x::y"]}}),
        "'native' covers ['go', 'rust', 'typescript']",
    ),
    ("native-not-object", _ledger(test_layer1={"native": TS_OK}), "'native' must be an object"),
    ("native-empty-list", _native([], RUST_OK), "native.typescript must be a non-empty list"),
    # Rule 6: native tests exist.
    ("native-missing-file", _native(["typescript/tests/x.ts::holds"], RUST_OK), "does not exist"),
    ("native-wrong-port", _native([f"{RUST_TESTS}::holds_twice"], RUST_OK), "does not exist"),
    ("native-missing-title", _native([f"{TS_TESTS}::holds"], RUST_OK), "does not exist"),
    ("native-missing-fn", _native(TS_OK, [f"{RUST_TESTS}::twice"]), "does not exist"),
    ("native-no-name", _native(TS_OK, [RUST_TESTS]), "does not exist"),
    (
        "native-not-a-test-file",
        _native(["typescript/package.json::vitest"], RUST_OK, '{"name": "vitest"}'),
        "does not exist",
    ),
    ("native-outside", _native(["typescript/tests/../x.test.ts::a"], RUST_OK), "does not exist"),
    ("rust-helper", _native(TS_OK, RUST_NEW, "fn new() {}\n"), "does not exist"),
    (
        "rust-attribute-of-another-fn",
        _native(TS_OK, RUST_NEW, "#[test]\nfn other() {}\nfn new() {}\n"),
        "does not exist",
    ),
    ("rust-commented-out", _native(TS_OK, RUST_NEW, "// #[test]\n// fn new() {}\n"), "not exist"),
    ("rust-in-comment", _native(TS_OK, RUST_NEW, "/* /**/ #[test]\nfn new() {} */"), "not exist"),
    ("typescript-commented-out", _native(TS_NEW, RUST_OK, "// it('new', f);\n"), "not exist"),
    ("typescript-only-a-string", _native(TS_NEW, RUST_OK, "log('new', f);\n"), "not exist"),
    ("typescript-in-a-string", _native(TS_NEW, RUST_OK, "log(`it('new', f)`);\n"), "not exist"),
    # Rule 7: exclusions have a reason.
    ("excluded-empty", _ledger(test_pure={"excluded": " "}), "'excluded' needs a reason"),
    ("native-excluded-empty", _native(TS_OK, {"excluded": ""}), "'excluded' needs a reason"),
    # Rule 8: the catalog is well-formed.
    ("no-faults", _catalog(), "catalog.json: no faults"),
    (
        "duplicate-fault",
        _catalog(
            ("lost-reply", "test_fault", ["XF-PUB-01"]),
            ("lost-reply", "test_scenario", ["XF-PUB-01"]),
        ),
        "fault 'lost-reply': duplicate id",
    ),
    (
        "fault-without-test",
        _catalog(("lost-reply", "test_gone", ["XF-PUB-01"])),
        "python_test 'test_gone' does not exist",
    ),
    (
        "two-faults-one-test",
        _catalog(
            ("lost-reply", "test_fault", ["XF-PUB-01"]),
            ("other-fault", "test_fault", ["XF-PUB-01"]),
        ),
        "'test_fault' is already the test of 'lost-reply'",
    ),
    (
        "fault-without-spec-ids",
        _catalog(("lost-reply", "test_fault", [])),
        "'spec_ids' must be a non-empty list",
    ),
    (
        "fault-unknown-spec-id",
        _catalog(("lost-reply", "test_fault", ["XF-PUB-99"])),
        "spec IDs not in docs/xflock-spec.md: ['XF-PUB-99']",
    ),
    # Rule 9: every port handles every catalog fault.
    *[
        (
            f"typescript-fault-{name}",
            _write_file(TS_FAULTS, text),
            "typescript/tests/fault_*.ts: no handler for catalog faults ['lost-reply']",
        )
        for name, text in (
            ("only-in-comment", TS_TABLE.replace("KEY", 'x: f, // "lost-reply": f')),
            ("only-in-list", TS_TABLE.replace("KEY", "") + 'const UNHANDLED = ["lost-reply"];\n'),
            ("only-in-other-table", TS_TABLE.replace("KEY", "") + 'const WHY = {"lost-reply": 1};'),
            ("only-inside-a-handler", TS_TABLE.replace("KEY", 'x: () => ({"lost-reply": 1})')),
        )
    ],
    *[
        (
            f"rust-fault-{name}",
            _write_file(RUST_FAULTS, text),
            "rust/src/locking/fault_tests.rs: no handler for catalog faults ['lost-reply']",
        )
        for name, text in (
            ("only-in-comment", RUST_TABLE.replace("KEY", '/* ("lost-reply", f) */')),
            ("only-in-list", RUST_TABLE.replace("KEY", "") + 'const N: &[&str] = &["lost-reply"];'),
            (
                "only-in-other-table",
                RUST_TABLE.replace("KEY", "") + 'const W: X = &[("lost-reply", 1)];',
            ),
            (
                "only-inside-a-handler",
                RUST_TABLE.replace("KEY", '("x", |_| g(&[("lost-reply", 1)]))'),
            ),
        )
    ],
    (
        "rust-fault-unhandled",
        lambda root: (root / RUST_FAULTS).unlink(),
        "rust/src/locking/fault_tests.rs: no handler for catalog faults ['lost-reply']",
    ),
]


@pytest.mark.parametrize(
    ("break_repo", "expected"),
    [case[1:] for case in BAD_REPOS],
    ids=[case[0] for case in BAD_REPOS],
)
def test_mapping_gate_reports(
    repo: Path, break_repo: Callable[[Path], None], expected: str
) -> None:
    break_repo(repo)
    errors, _summary = check_test_mapping.check_mapping(repo)
    assert any(expected in err for err in errors), errors


# Rule 10: no port test is switched off.
@pytest.mark.parametrize(
    ("rel_file", "text"),
    [
        (RUST_TESTS, "#[test]\n#[ignore]\nfn off() {}\n"),
        (RUST_TESTS, '#[test]\n#[ignore = "slow"]\nfn off() {}\n'),
        (RUST_FAULTS, "#[test]\n#[cfg_attr(\n    windows,\n    ignore\n)]\nfn off() {}\n"),
        (RUST_TESTS, "# [ignore]\n#[test]\nfn off() {}\n"),
        ("rust/cli/src/main.rs", "#[test]\n#[ignore]\nfn off() {}\n"),
        (RUST_TESTS, "#[cfg(any())]\n#[test]\nfn off() {}\n"),
        (RUST_TESTS, "#[test]\n#[cfg(not(test))]\nfn off() {}\n"),
        (RUST_TESTS, '#[cfg(feature = "slow")]\n#[allow(unused)]\npub(crate) mod off {}\n'),
        (RUST_TESTS, '#[cfg(feature = "slow")]\nproptest! {}\n'),
        (RUST_TESTS, '#![cfg(target_os = "none")]\n'),
        *[
            (TS_TESTS, f"{call}('off', () => {{}});\n")
            for call in (
                "it.skip",
                "it.only",
                "it.skip.each([1])",
                "describe.todo",
                "it.skipIf(win)",
                "it.runIf(win)",
                "it.fails",
                "xit",
                "xtest",
                "x" + "describe",
                "it.skip ",
                "it['skip']",
                "it\n  .skip",
                "const t = win ? it : it.skip; t",
                "const { skip } = it; skip",
                "it('new', { skip: true }, () => {}); f",
            )
        ],
        ("typescript/src/other.test.ts", "it.skip('off', () => {});\n"),
    ],
)
def test_mapping_gate_reports_a_switched_off_test(repo: Path, rel_file: str, text: str) -> None:
    _append(rel_file, text)(repo)
    errors, _summary = check_test_mapping.check_mapping(repo)
    assert len(errors) == 1, errors
    assert errors[0].startswith(f"{rel_file}:"), errors
    assert "test switched off by" in errors[0]


@pytest.mark.parametrize(
    ("rel_file", "text"),
    [
        (RUST_TESTS, "#[test]\nfn off() { if cfg!(windows) { return; } }\n"),
        (TS_TESTS, "it('off', () => { if (win) return; });\n"),
        # None of these is a test that is switched off.
        (RUST_TESTS, '#[cfg(not(test))]\n#[doc = "ignore"]\nfn helper() {} // #[ignore]\n'),
        (RUST_TESTS, '#[cfg(target_os = "macos")]\n#[test]\nfn on() {}\n'),
        (TS_TESTS, "let fails = 'skip'; f(fails); // it.skip('x')\n"),
        ("typescript/node_modules/x/index.js", "it.skip('off', () => {});\n"),
        ("rust/target/debug/build/x.rs", "#[test]\n#[ignore]\nfn off() {}\n"),
    ],
)
def test_mapping_gate_does_not_report(repo: Path, rel_file: str, text: str) -> None:
    """The first two do switch tests off. No text search can see that, as the docstring says."""
    _append(rel_file, text)(repo)
    assert check_test_mapping.check_mapping(repo)[0] == []


def test_mapping_gate_passes_a_complete_repository(repo: Path) -> None:
    errors, summary = check_test_mapping.check_mapping(repo)
    assert errors == []
    assert summary == (
        "6 Python tests (1 catalog faults, 5 mapping rows); active languages: typescript, rust"
    )


def test_mapping_gate_accepts_a_per_language_exclusion(repo: Path) -> None:
    _native(TS_OK, {"excluded": "Rust has no such call."})(repo)
    assert check_test_mapping.check_mapping(repo)[0] == []


def test_mapping_gate_wants_an_empty_native_object_before_any_port_exists(repo: Path) -> None:
    (repo / "rust/Cargo.toml").unlink()
    (repo / "typescript/package.json").unlink()
    errors, _summary = check_test_mapping.check_mapping(repo)
    assert errors == [
        "test-mapping.json: test_layer1: 'native' covers ['rust', 'typescript'], "
        "but the active languages are []."
    ]
    _ledger(test_layer1={"native": {}})(repo)
    assert check_test_mapping.check_mapping(repo)[0] == []
