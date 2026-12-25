---
type: is
id: is-01mapmw2q5d4j8axsbn6s60k94
title: Acquire on Linux SMB can fail with ENOENT although the parent exists
kind: bug
status: in_progress
priority: 1
version: 10
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
hold: null
hold_until: null
created_at: 2026-12-25T13:05:02.693Z
updated_at: 2026-12-25T18:28:16.164Z
started_at: 2026-12-25T18:28:16.164Z
---
Seen once in CI on PR #15 at f5243aa (job 160104321841, kill test, mixed languages): the publish rename kept reporting ENOENT while the stage directory seemed to be there, so acquire raised FileNotFoundError after three quick retries. No overlap; the lock was free afterwards. The code is _try_commit_stage in python/src/xflock/locking.py and its copies in TypeScript and Rust; it is on main too. The existence check of the stage can be answered by the client without the server. Find the cause, decide the rule for all three languages, and add a fault to the catalog.

## Notes

Cause shown by a comparison run on #15 (7534136): SMB directory leases of Samba 4.22 and later. Overlap test 92 s with leases, 2 s without; holds in six kill tests 166 against 8040 (server setting) and 7681 (client nohandlecache); the false ENOENT in 3 of 6 kill tests against 0 of 12. The ENOENT is STATUS_DELETE_PENDING for a rename onto a lock in removal; it also occurs briefly without leases. No new rule before the design studies (xf-vkkn) report.
