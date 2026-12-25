---
type: is
id: is-01mapmw2q5d4j8axsbn6s60k94
title: Acquire on Linux SMB can fail with ENOENT although the parent exists
kind: bug
status: in_progress
priority: 1
version: 4
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T13:05:02.693Z
updated_at: 2026-12-25T13:53:11.244Z
---
Seen once in CI on PR #15 at f5243aa (job 160104321841, kill test, mixed languages): the publish rename kept reporting ENOENT while the stage directory seemed to be there, so acquire raised FileNotFoundError after three quick retries. No overlap; the lock was free afterwards. The code is _try_commit_stage in python/src/xflock/locking.py and its copies in TypeScript and Rust; it is on main too. The existence check of the stage can be answered by the client without the server. Find the cause, decide the rule for all three languages, and add a fault to the catalog.

## Notes

Interim diagnosis: began with ubuntu-26.04 and Samba 4.23.6 in the SMB job (6073a8f, #13 C9), not with PR #15. 33 jobs and 42 two-mount kill tests on Samba 4.19.5 without a failure; 5 jobs and 9 tests on 4.23.6 with 3 failures. Hypothesis, unproven: directory leases keep a removed lock directory delete-pending, and Linux maps the rename to ENOENT. No path to two holders found. Direction: treat it as contention, remove rename_enoent_retries. Table: https://github.com/jlevy/xflock/pull/15#issuecomment-8067981653
