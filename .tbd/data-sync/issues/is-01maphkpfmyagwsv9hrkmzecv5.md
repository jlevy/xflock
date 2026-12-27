---
type: is
id: is-01maphkpfmyagwsv9hrkmzecv5
title: "Design: remaining findings on #9"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:02.292Z
updated_at: 2026-12-27T16:39:28.981Z
closed_at: 2026-12-27T16:39:28.981Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 11.2 Remaining findings on #9

| Finding | Decision |
| --- | --- |
| #9 B1 | Implement differently: section 8, rule 4. Owner #9 |
| #9 B2 | Implement differently, and more simply than suggested: spec coverage stops reading the ledger at all (section 8). Owner #9 |
| #9 B3 | Implement as suggested, kept small. New hand-written `conformance/vector-goldens.json` (outside `vectors/`, which tools and ports enumerate): entries `{file, case, expected, why}` whose expectation was worked out by hand from the spec. `generate_vectors.py --check` fails unless every listed case exists with exactly that expectation and every spec ID cited by a vector file (27 today) has at least one golden case. Owner #9 |
| #9 B4 | Implement as suggested: duplicate-key and depth cases (section 3), `boot:` grammar cases (section 12), the object-depth boundary pair in place of `rec-invalid-deep-nesting`. The Windows lock-path cases are the family `win_lock_path_cases` of section 5.2. Owner #9 |
| #9 B5 | Implement as suggested. `_fs._rename_file_exclusive_on_win32`: drop the `os.rename is _REAL_OS_RENAME` test; the function itself is the seam (tests that fault the retire rename on Windows patch it instead of `os.rename`). When the exclusive primitive is unavailable on Windows, fall back to `os.rename` and log one warning per process. Never fail: a failed release would strand the lock. Owner #9. Risk: Windows-only tests that patch `os.rename` for the retire step need the new patch point; only the Windows CI leg shows them |
| #9 B6 | Implement differently: `run_conformance.py --require-capabilities a,b,...` fails when a listed capability is missing on the host. Each CI leg passes the list its runner must have, so a scenario gated by those capabilities can no longer be skipped silently. Also print each skipped scenario with its missing capability, and pass `-rs` to pytest in CI. A pinned skip count per OS is declined: it breaks on every new scenario and says less than the capability list. Owner #9. The hidepid capability is added in section 7 |
| #9 B7 | Implement as suggested: rename `boot-id-mismatch-non-local-unknown` to `boot-id-non-uuid-mismatch-unknown`, and add the one privileged Linux scenario (hidden procfs, two uids, `EPERM` from `kill`): section 7.1. **Revised:** a sticky-parent two-uid scenario is not added (probe evidence and reason in section 7.1; unit tests instead), and the negative side of the local-file-system gate stays with unit tests and the #13 harness. Owner #9 |
| #9 B8 | Implement as suggested: the interop check counts acquisitions that observed a held lock, per language pair, prints the count and fails below a small minimum; the negative probe uses the same timing as the real run. Owner #9 |
| #9 B9 | Implement: section 8. Owner #9 |
| #9 B10 | Resolved by section 8: `--active-langs` is removed and the active set is derived. Owner #9 |
| #9 B11 | Defer (post-merge simplification) |
| #9 A4 | Implement: section 8 keeps explicit native mappings, exclusions, and the missing, duplicate and orphan checks; shared metadata is derived |
