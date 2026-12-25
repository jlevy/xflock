---
type: is
id: is-01mapmw2q5d4j8axsbn6s60k94
title: Acquire on Linux SMB can fail with ENOENT although the parent exists
kind: bug
status: closed
priority: 1
version: 12
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
hold: null
hold_until: null
created_at: 2026-12-25T13:05:02.693Z
updated_at: 2026-12-25T19:36:33.698Z
started_at: 2026-12-25T18:28:16.164Z
closed_at: 2026-12-25T19:36:33.698Z
close_reason: "Done in PR #16 at fb1ccab in all three languages: a refused publish waits until the caller's deadline, whatever the errno. No false ENOENT in 6,354 acquires of ordinary use and in the kill tests on a real Samba 4.23.6 (CI jobs 160256868679 and 160256868988)."
resolution: null
duplicate_of: null
---
Seen once in CI on PR #15 at f5243aa (job 160104321841, kill test, mixed languages): the publish rename kept reporting ENOENT while the stage directory seemed to be there, so acquire raised FileNotFoundError after three quick retries. No overlap; the lock was free afterwards. The code is _try_commit_stage in python/src/xflock/locking.py and its copies in TypeScript and Rust; it is on main too. The existence check of the stage can be answered by the client without the server. Find the cause, decide the rule for all three languages, and add a fault to the catalog.

## Notes

Cause: a rename onto a lock directory that is being removed gets STATUS_DELETE_PENDING, which Linux reports as ENOENT; directory leases of Samba 4.22 and later make that state last long (comparison run on #15 at 7534136; details in xf-6q8g and xf-2sqp).
Decided rule: a refused publish rename whose stage is still in place means "not acquired", whatever the errno, and the caller waits until its deadline. Measured in Python (xf-j8ux), being ported for PR #16. Until then the SMB job can fail with it now and then.
