---
type: is
id: is-01maphkr1vqaywq6cn04fw9c5t
title: "Design: choices that belong to the owner"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:03.899Z
updated_at: 2026-12-27T16:39:29.021Z
closed_at: 2026-12-27T16:39:29.021Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## Open for the user

Only choices that belong to the owner. Everything else in this file is decided. Work proceeds on the default in each row unless the owner says otherwise.

| # | Choice | Recommended default | If the owner chooses otherwise |
| --- | --- | --- | --- |
| 1 | Bead xf-zdkt: ship TypeScript 0.1.0 as pure, zero-dependency code that is limited on Windows (section 10) | Confirm, with the six conditions of section 10, and without the promise of a pluggable native backend | A native Windows binding is a separate package and a separate project; nothing in this stack changes |
| 2 | Bead xf-x4ze: one root `VERSION` for all three packages (section 9) | Confirm, with `devtools/set_version.py` as the only writer of the copies | Independent versions per package would remove `VERSION`, the writer and the lockstep checks from #13 |
| 3 | Bead xf-gk07: the protected `release` environment and the trusted publishers (#13 B3) | Before the first tag: create the GitHub environment `release` with the owner as required reviewer and deployments limited to `v*` tags, and name that environment in the PyPI, npm and crates.io trusted publishers. The workflow already names the environment after #13 | The steps are in `docs/publishing.md` |
| 4 | Rust public API before the first publish (section 4) | Accept: `release(&self)` is the only release method (no consuming `release(self)`); `with_xflock` returns `WithLockError::{Acquire, Body, Release}`, and a release failure after a successful closure returns `Release` and drops the closure's value; `LockOptions` fields are private; the two `_S` constants are gone; enums are `#[non_exhaustive]` | A consuming release that hands the handle back on failure is possible but needs one more error type |
| 5 | TypeScript public API before the first publish (sections 4 and 9) | Accept: the `VERSION` export is removed; `using` and `await using` throw `LockLostError` when the lock was lost and report a failed release; `ForeignEntriesLeftoverError` is exported | Keeping `VERSION` means `typescript/src/index.ts` becomes a fourth copy that `set_version.py` writes and the verifier checks |
| 6 | Python public API before the first publish (section 12) | Accept: `ForeignEntriesLeftoverError` is exported | Folding it into a plain `OSError` again makes "released, but the directory is left" indistinguishable from "not released" |

Not the owner's to decide, but the owner should know they are unverified until the CI legs run: whether macOS `ps` honours `TZ` (section 10, condition 3: a safety condition); which Tier 2 scenarios TypeScript must decline on Windows (#11 B22); the Windows-only patch point of #9 B5.
