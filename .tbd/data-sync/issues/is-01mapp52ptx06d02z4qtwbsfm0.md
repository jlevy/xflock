---
type: is
id: is-01mapp52ptx06d02z4qtwbsfm0
title: Rust on Windows cannot tell that a lock directory was replaced
kind: bug
status: closed
priority: 2
version: 3
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T13:27:26.169Z
updated_at: 2026-12-25T15:33:41.391Z
closed_at: 2026-12-25T15:33:41.391Z
close_reason: "Done: fixes on #15 with CI green; dispositions for Review D posted on #8 to #13."
resolution: null
duplicate_of: null
---
lstat in rust/src/fs.rs (metadata_to_stat_info) reports dev 0 and ino 0 on Windows, and the crate reads 0 as 'cannot tell, assume the same'. If a lock is replaced while its record or listing cannot be read, a release returns an error where Python and TypeScript report the lock as lost. No way to two holders was found: removal goes by token. Found by a new test on Windows CI (PR #15, 1a28128). Decision: take the IDs from the handle that lstat opens anyway, and fall back to 0. In work for PR #15.

## Notes

Rust fixed and green on Windows CI (630d29b). Python and TypeScript follow the same rule for unknown IDs, and TypeScript compares exact IDs; committed, pushed with the next batch of PR #15. Left as they are, no harm found: the prune check goes on if the first ID is unknown and the second is known; Node 24.0 and 24.1 (libuv 1.50) can report two volume numbers for one directory.
