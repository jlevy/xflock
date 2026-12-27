---
type: is
id: is-01maphkqdzkyf3cb51n6qhh0ae
title: "Design: remaining findings on #13"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:03.263Z
updated_at: 2026-12-27T16:39:29.004Z
closed_at: 2026-12-27T16:39:29.004Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 11.5 Remaining findings on #13

### Table

| Finding | Decision |
| --- | --- |
| #13 B1 | Implement in part now (`conformance/diff_fuzz.py`), each item with a seeded-divergence test in the style of `--self-test-detect-divergence`. (1) A `lock_path` family with an explicit mode (POSIX or Windows) and working directory: Python (`_anchor_lock_path`, section 5.2) and TypeScript evaluate every case; Rust evaluates the cases the vector rule of section 5.2 gives it (absolute inputs in the host's own mode). (2) Floats are compared exactly; the `proc_stat` generator keeps `starttime`, `btime` and `clk_tck` below 2^53 so the arithmetic is exact in all three. (3) Generators for duplicate keys that hide a deep value (section 3) and for non-canonical `boot:` values (section 12). Deferred to one bead: the `/proc` whitespace and integer generators (they belong to the grammar alignment deferred in section 12) and item 4 of the finding (operations the fuzzer never calls). Owner #13 |
| #13 B2 | Implement with #12 B6 (section 11.4): the same aged pin and `with:` block in `release.yml`. Owner #13 |
| #13 B3 | Implement the repository side now: uncomment `environment: release` on the four privileged jobs of `release.yml`; add a test in `test_docs_and_workflows.py` that every job block containing `id-token: write` or `contents: write` has the line `environment: release`; put the settings steps in `docs/publishing.md`. Creating the environment with required reviewers and a `v*` tag rule, and naming it in each trusted publisher, is the owner's action (bead xf-gk07 stays open; see "Open for the user"). Owner #13 |
| #13 B4 | No change: the sentence is true once #11 B4 lands (section 11.3) |
| #13 B5 | Resolved by section 8: there is nothing to refresh; `docs/development.md` says a new test needs a row or a catalog fault. Owner #13 |
| #13 B6 | Implement in part now. `test_docs_and_workflows.py`: remove comment lines from the workflow text before every substring assertion, and fail on a step with `if: false` in `release.yml`; that catches two of the finding's three mutations. `docs/publishing.md`: a `publish=false` rehearsal on `main` is a required step before the first tag and after every change to `release.yml`. Deferred to a bead: assertions on parsed YAML structure. They need a YAML parser as a new development dependency and are best written against a workflow that has run once. Owner #13 |
| #13 B7 | Implement as suggested: in the crates.io job run `cargo package --locked`, compare the SHA-256 of the result with the manifest, then `cargo publish --locked --no-verify`. The packaging and the comparison run before the registry token is obtained. Owner #13 |
| #13 B8 | Implement the pins in `release.yml`: the explicit runner image that `ubuntu-latest` resolves to on the day of the change (for example `ubuntu-24.04`) and one exact Node version, the same in every job. Dry-run steps are declined: a dry run does not contact the registry's publisher configuration, which is the failure the finding describes; the recovery from a partial release is to fix the registry and re-run the failed job, which reuses the stored artifacts (Review A, A1), and `docs/publishing.md` says so. A real preflight (exchange the OIDC token with each registry before any upload) is deferred with xf-gk07, because it can only be built once the publishers exist. Owner #13 |
| #13 B9 | Implement as suggested, and reject a `--main-ref` outside `refs/`: section 9 |
| #13 B10 | Implement as suggested: section 9 |
| #13 B11 | Implement as suggested, in `verify_release_plan.py` for now: section 9 |
| #13 B12 | Implement as suggested: section 9 |
| #13 B13 | Implement: a second fuzz run with `--seed "$GITHUB_RUN_ID"` on pushes to `main` only (`if: github.event_name == 'push'`). The failure message already prints the seed. Not on pull requests: a fresh seed must not fail an unrelated change. The independent oracle is #9 B3. Owner #13 |
| #13 B14 | Implement: section 8 gives the four Tier 5 tests ledger rows with `native` entries. The Rust non-UTF-8 parent test exists after section 5.4; the macOS flush choice is guarded by the clippy list of section 11.4 (#12); the TypeScript entries are exclusions where pure Node cannot express the case. Owner #13 |
| #13 B15 | Implement: update the table in `SUPPLY-CHAIN-SECURITY.md` and add the sentence on pin changes from section 11.4. Owner #13 |
| #13 B16 | Defer to a bead: Rust and TypeScript drivers in the multi-host lab image. It predates this stack and needs the lab |
| #13 B17 | Resolved by section 8 (path filter excludes `conformance/test-mapping/**`; no inventories). Owner #13 |
| #13 B18 | Implement as suggested: section 9 |
| #13 B19 | Implement the first half now (section 9: writer, lockfile check, tests read `VERSION`). The verifier consolidation is deferred |
| #13 B20 | Defer (post-merge simplification): one Layer 0 adapter per language, migrated one family at a time |
| #13 B21 | Defer (post-merge simplification): one local composite setup action |
| #13 A6 | Implement: section 9 |

### What else #13 owns from other sections

- Matrix (`conformance/fs-policy-matrix.md`; table rows change only here): row 13 and the long-path test (#8 B6, section 11.1); row 16 (section 6.4); the clock sentence beside row 11 (#11 B12); the preamble and rows 1 and 13 (section 10, condition 4).
- Documents: the "non-blocking" wording (section 6.3); the README limits (section 10); the notes on Windows path differences (section 5.2) and on `lock_name` (#12 B12); `docs/development.md` and `docs/publishing.md` call sites (sections 8 and 9).
- CI: TypeScript in the Windows Tier 2 run (#11 B22, section 11.3); the ledger items of section 8; the checker without arguments.
- After the rebase on #11: the verifier no longer looks for `VERSION` in `typescript/src/index.ts` (section 9).
