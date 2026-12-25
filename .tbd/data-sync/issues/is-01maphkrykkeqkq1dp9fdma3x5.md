---
type: is
id: is-01maphkrykkeqkq1dp9fdma3x5
title: "Decision: public API of the three packages before the first release"
kind: task
status: open
priority: 2
version: 2
labels:
  - decision
dependencies: []
parent_id: is-01makt5gyqdj4v474s33pvxn8k
created_at: 2026-12-25T12:08:04.819Z
updated_at: 2026-12-25T15:48:43.076Z
---
Awaits the owner's sign-off. The code implements the default of each row. Changing one after publishing breaks users.

- Rust: `release(&self)` is the only release method. If the closure of `with_xflock` succeeds and only the release fails, the call returns `WithLockError::Release` and drops the closure's value. `LockOptions` fields are private; enums are `#[non_exhaustive]`.
- TypeScript: no `VERSION` export. `using` and `await using` throw `LockLostError` when the lock was lost, and report a failed release. `ForeignEntriesLeftoverError` is exported.
- Python: `ForeignEntriesLeftoverError` is exported.

## Notes

To be decided by the coordinating agent after the simplifications (xf-i1hf), because they may remove parts of the public API.
