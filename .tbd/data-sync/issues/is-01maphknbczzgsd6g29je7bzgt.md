---
type: is
id: is-01maphknbczzgsd6g29je7bzgt
title: "Design: test-mapping ledger"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:01.131Z
updated_at: 2026-12-27T16:39:28.950Z
closed_at: 2026-12-27T16:39:28.950Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 8. Test-mapping ledger

Findings: #9 B1, B2, B9, #9 A4, #11 B24, #12 B5, B14, B15 (B10 falls out of it).

Measured on L5: 196 Python tests; 103 rows repeat the catalog; 35 cite scenarios; 26 cite vectors only, and 23 of those test Layers 1 to 3 (they use `acquire_xflock`, `_fs`, `_liveness`, `monkeypatch` or `tmp_path`); 21 name native tests; 11 are exclusions. 22 of the fault and scenario rows carry `spec_ids` that differ from the entries they cite. The four ledger files total 7,157 lines. Native names can already be found by source search (22 of 22 Rust, 16 of 16 TypeScript), and every catalog fault id already appears as a string literal in each port's fault sources (103 of 103 in both).

### Files

| File | Fate |
| --- | --- |
| `conformance/faults/catalog.json` | kept; remove the `fault_count` field and the number in `description` |
| `conformance/test-mapping/test-mapping.json` | kept, hand-written, schema 2, only the Python tests that no catalog fault names (93 today) |
| `conformance/test-mapping/python-tests.json` | deleted (#9) |
| `conformance/test-mapping/ts-tests.json`, `rust-tests.json` | never created: #11 and #12 drop the commits that add them |
| Rust source scanner, `discover_ts_tests`, `--refresh-*`, `--check`, `--active-langs` in `devtools/check_test_mapping.py` | deleted; the tool takes no arguments |

### Schema 2

The example shows the shapes; its test names and references are illustrative.

```json
{
  "schema_version": 2,
  "tests": {
    "test_basic_lifecycle": {
      "covered_by": ["scenario:basic-lifecycle-and-make-parents"]
    },
    "test_earlier_boot_rule_decision_table": {
      "covered_by": ["vector:liveness_rule6:s2a-example-case"],
      "native": {
        "typescript": ["typescript/tests/xflock.test.ts::earlier boot decision table"],
        "rust": ["rust/src/liveness.rs::earlier_boot_decision_table"]
      }
    },
    "test_xflock_threaded_and_multiprocess_mutual_exclusion_counter_oracle": {
      "native": {
        "typescript": ["typescript/tests/xflock.test.ts::xflock_async_worker_threads_and_child_process_mutual_exclusion_counter_oracle"],
        "rust": {"excluded": "example of a per-language exclusion with its reason"}
      }
    },
    "test_locking_is_zero_dependency_stdlib_only": {
      "excluded": "Python AST check of the package's imports; cargo tree and publint cover the ports"
    }
  }
}
```

- Keys of `tests` are Python test function names. They must be unique across the scanned files.
- A row has `covered_by`, `native`, or both; or it has only `excluded`.
- `covered_by` entries: `scenario:<id>`, `vector:<file stem>`, `vector:<file stem>:<case id>`.
- `native.<language>` is a non-empty list of `<repo-relative file>::<name>`, or `{"excluded": "<reason>"}`. `<name>` is the Rust function name, or the innermost vitest title.
- No `spec_ids`, tiers or dispositions. Nothing else is stored.

### Derived at check time

- The Python inventory: module-level `test_*` functions of `python/tests/test_xflock.py` by AST (#13 adds `python/tests/test_tier5_hardening.py` to the list).
- The fault rows: each catalog entry's `python_test`.
- The active languages: `typescript` if `typescript/package.json` exists, `rust` if `rust/Cargo.toml` exists. Nothing is active in #9, TypeScript from #11, Rust from #12.
- Whether a Python test reaches above Layer 0: the names used by the test function and, transitively, by the helper functions of the same file that it calls include any of `acquire_xflock`, `release_xflock`, `xflock`, `XfLock`, `_fs`, `_liveness`, `locking`, `monkeypatch`, `tmp_path`.

### Checker behaviour (`devtools/check_test_mapping.py`, owner #9)

Exit non-zero, naming the test or file and line, when:

1. The file does not load, has a duplicate key, has an unknown field, or `schema_version` is not 2.
2. A Python test is neither a catalog `python_test` nor a key of `tests`; or it is both; or a key of `tests` is not a Python test.
3. A `covered_by` reference does not resolve (scenario id, vector file, vector case id).
4. A test that reaches above Layer 0 has neither a `scenario:` reference nor a `native` key. Layer 0 vectors alone never cover a Layer 1 to 3 test. This is the fix for #9 B1.
5. The keys of a `native` object are not exactly the active languages. In #9 such rows carry `"native": {}`.
6. A native reference does not resolve: the file must exist, and it must contain `fn <name>(` (Rust) or the title as a string literal in single, double or backtick quotes (TypeScript).
7. An `excluded` reason is empty.
8. A catalog fault is malformed: duplicate `id`, a `python_test` that does not exist or is named by two faults, empty `spec_ids`, or a spec ID that the spec does not define.
9. For an active language, a catalog fault `id` does not appear as a string literal in that port's fault sources (`typescript/tests/fault_*.ts`; `rust/src/locking/fault_tests.rs`).
10. A test is switched off: a line matching `#[ignore` or `#[cfg_attr(` with `ignore` anywhere under `rust/src` or `rust/tests`; or `.skip(`, `.only(`, `.todo(`, `.skipIf(`, `.runIf(`, `.fails(`, `xit(`, `xtest(`, `xdescribe(` anywhere under `typescript/tests`. None exists today. This is the fix for #12 B5 and keeps what `vitest list` caught for `it.skip`.

`devtools/check_spec_coverage.py` (owner #9): delete `_scan_test_mapping` and the ledger input. An ID is covered only by a vector case, a scenario or a catalog fault. The repro in #9 B2 then fails as it should. Per-language coverage follows from construction: every port's vector test runs every vector file, Tier 2 runs every driver, and rule 9 covers faults.

Gates that are kept: a new Python test needs a disposition (rule 2); a named native test must exist (rule 6); a fault must reference a real Python test and be handled in each port (rules 8, 9); exclusions need a reason (rule 7). Gates that are dropped because they compare a file with itself: the three inventory comparisons.

What is declined from #9 B1: a per-target `layer` or `seam` field and a per-language record of the injection boundary. Both are hand-written claims that no tool can verify, which is what B9 removes. Rule 4 is derived instead, and section 7 fixes the gaps themselves.

### Checker tests (owner #9, `conformance/tests`)

One failing fixture per rule 1 to 10, one passing fixture, and the #9 B2 repro for coverage (an ID cited by no vector, scenario or fault is reported uncovered).

### What each layer changes

- #9: schema 2 with 93 rows; rows that need native coverage carry `"native": {}`; rewrite the checker and its tests; delete `python-tests.json`; drop `fault_count`; update `Makefile:47-50` and `.github/workflows/ci.yml:225-226` (L2 numbering) to call the tool without arguments; update the inventory text in `docs/project/specs/active/plan-2026-12-24-cross-language-conformance-and-ports.md` (`:327-346`, `:697-698`).
- #11: add a `typescript` entry to every `native` object (44 rows: the 21 old native rows and the 23 rows flagged by rule 4), by naming an existing test, writing the test, or excluding with a reason; add handlers for the five new catalog faults of sections 1 and 2 and extend the handler of `release-receipt-proves-release-after-error`; remove the `103` and `469` literals from `typescript/tests/fault_catalog.test.ts` and `conformance_vectors.test.ts` (compare with the loaded lists instead).
- #12: add a `rust` entry to every `native` object; add the fault handlers; replace `execute_fault`'s `match` and `ALL_CATALOG_FAULTS` (`fault_tests.rs:629-745`) with one static table of `(id, handler)` so the list and the dispatcher cannot drift; compare the table with the catalog whenever the catalog is present; remove the `103` literals. Rust keeps its own table because the packaged crate's tests run without `conformance/`; rule 9 is the repository-side half of that comparison.
- #13: add `test_tier5_hardening.py` to the scanned files and give its tests rows; exclude `conformance/test-mapping/**` from the path filter of `.github/workflows/verify-network-fs.yml:22`; call the tool without arguments in `Makefile:61`, `ci.yml:516` and `release.yml`; replace the refresh step in `docs/development.md:214` and `:234-235` (this also settles #13 B5: there is nothing to refresh, a new test needs a row or a catalog fault).

### Risks

- Rule 4 creates visible work in #11 and #12: 23 rows need a real native test or a written reason. That is the false coverage #9 B1 reported, now made explicit.
- Rule 6 finds names by text search. It proves a test with that name exists in that file, not that it runs. Rule 10 closes the explicit ways of switching a test off; an early `return` inside a test body is not detected.
