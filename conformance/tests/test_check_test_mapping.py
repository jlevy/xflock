"""
Tests for `devtools/check_test_mapping.py` on a small fixture repository with both ports
active.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from devtools import check_test_mapping  # noqa: E402

LEDGER = "conformance/test-mapping/test-mapping.json"
CATALOG = "conformance/faults/catalog.json"
PY_TESTS = "python/tests/test_xflock.py"
RUST_TESTS = "rust/tests/lock.rs"
RUST_FAULTS = "rust/src/locking/fault_tests.rs"
TS_TESTS = "typescript/tests/lock.test.ts"
TS_FAULTS = "typescript/tests/fault_handlers.ts"

GOOD_FILES: dict[str, str] = {
    "docs/xflock-spec.md": "[`XF-PUB-01`] and [`XF-RET-01`]\n",
    "typescript/package.json": "{}\n",
    "rust/Cargo.toml": "",
    PY_TESTS: """
from xflock import _protocol, acquire_xflock

def _hold(path):
    return acquire_xflock(path)

def _hold_twice(path):
    return _hold(path), _hold(path)

def test_fault(tmp_path): ...
def test_scenario(tmp_path): ...
def test_pure(): _protocol._is_valid_token("x")
def test_layer1(): _hold_twice("a.lock")
def test_python_only(tmp_path): ...
""",
    RUST_TESTS: "#[test]\nfn holds_twice() {}\n",
    RUST_FAULTS: 'static FAULTS: &[(&str, fn())] = &[("lost-reply", lost_reply)];\n',
    TS_TESTS: "it('holds \"a\" twice', () => {});\nit.each([1])(`holds %i times`, () => {});\n",
    TS_FAULTS: 'export const handlers = { "lost-reply": lostReply };\nprocess.exit(1);\n',
}
GOOD_JSON: dict[str, dict[str, Any]] = {
    "conformance/vectors/tokens.json": {"domain": "tokens", "token_cases": [{"id": "tok-ok"}]},
    "conformance/scenarios/core.json": {"scenarios": [{"id": "lifecycle"}]},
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


def _append(rel_file: str, text: str) -> Callable[[Path], None]:
    return lambda root: _write(root, rel_file, GOOD_FILES[rel_file] + text)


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


def _native(typescript: object, rust: object) -> Callable[[Path], None]:
    return _ledger(test_layer1={"native": {"typescript": typescript, "rust": rust}})


RUST_OK = [f"{RUST_TESTS}::holds_twice"]
TS_OK = [f"{TS_TESTS}::holds %i times"]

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
    ("bad-vector-file", _ledger(test_pure={"covered_by": ["vector:gone"]}), "does not resolve"),
    ("bad-vector-case", _ledger(test_pure={"covered_by": ["vector:tokens:x"]}), "does not resolve"),
    ("bad-kind", _ledger(test_pure={"covered_by": ["fault:lost-reply"]}), "does not resolve"),
    # Rule 4: a vector does not cover a test that reaches above Layer 0, here two helpers deep.
    (
        "vector-only-layer1",
        _ledger(test_layer1={"covered_by": ["vector:tokens:tok-ok"]}),
        "test_layer1: the test uses Layer 1 to 3, which no vector exercises",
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
    (
        "typescript-fault-unhandled",
        lambda root: _write(root, TS_FAULTS, "// lost-reply\n"),
        "typescript/tests/fault_*.ts: no handler for catalog faults ['lost-reply']",
    ),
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
            )
        ],
    ],
)
def test_mapping_gate_reports_a_switched_off_test(repo: Path, rel_file: str, text: str) -> None:
    _append(rel_file, text)(repo)
    errors, _summary = check_test_mapping.check_mapping(repo)
    assert len(errors) == 1, errors
    assert errors[0].startswith(f"{rel_file}:"), errors
    assert "test switched off by" in errors[0]


def test_mapping_gate_passes_a_complete_repository(repo: Path) -> None:
    errors, summary = check_test_mapping.check_mapping(repo)
    assert errors == []
    assert summary == (
        "5 Python tests (1 catalog faults, 4 mapping rows); active languages: typescript, rust"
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
