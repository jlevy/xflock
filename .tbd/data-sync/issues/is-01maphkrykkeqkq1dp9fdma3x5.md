---
type: is
id: is-01maphkrykkeqkq1dp9fdma3x5
title: "Decision: public API of the three packages before the first release"
kind: task
status: closed
priority: 2
version: 4
spec_path: docs/project/specs/done/plan-2026-12-24-cross-language-conformance-and-ports.md
labels:
  - decision
dependencies: []
parent_id: is-01makt5gyqdj4v474s33pvxn8k
created_at: 2026-12-25T12:08:04.819Z
updated_at: 2026-12-27T16:39:31.661Z
closed_at: 2026-12-25T19:36:34.002Z
close_reason: "Decided by the coordinating agent, to whom the owner delegated decisions of this kind: every default stays. The simplifications removed none of these names. A failed release after a successful closure is reported in all three languages, as leaving a Python with block does. No VERSION export in TypeScript: the package metadata has it, and adding one later breaks nobody. Report to the owner with the review of #16."
resolution: null
duplicate_of: null
---
Awaits the owner's sign-off. The code implements the default of each row. Changing one after publishing breaks users.

- Rust: `release(&self)` is the only release method. If the closure of `with_xflock` succeeds and only the release fails, the call returns `WithLockError::Release` and drops the closure's value. `LockOptions` fields are private; enums are `#[non_exhaustive]`.
- TypeScript: no `VERSION` export. `using` and `await using` throw `LockLostError` when the lock was lost, and report a failed release. `ForeignEntriesLeftoverError` is exported.
- Python: `ForeignEntriesLeftoverError` is exported.

## Notes

To be decided by the coordinating agent after the simplifications (xf-i1hf), because they may remove parts of the public API.
