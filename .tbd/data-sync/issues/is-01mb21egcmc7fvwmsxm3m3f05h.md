---
type: is
id: is-01mb21egcmc7fvwmsxm3m3f05h
title: "Flaky test: S9 on_contention test uses a 40 ms timeout and fails on slow Windows runners"
kind: bug
status: closed
priority: 2
version: 2
labels:
  - pr-43
  - tests
dependencies: []
created_at: 2026-12-29T23:16:28.180Z
updated_at: 2026-12-29T23:31:49.678Z
closed_at: 2026-12-29T23:31:49.678Z
close_reason: "Fixed by 05a4b5f53 (#43, tests only): the slow-callback tests use a fake clock. Both Windows Python jobs pass."
resolution: null
duplicate_of: null
---
CI: "Python test (windows-latest, Python 3.14)" failed on #43 at 18ffae5d2 (job 162880540832) in test_s9_slow_on_contention_refreshes_inspection_after_holder_releases: `assert len(seen) == 1`, seen was empty. The job passed at b8a5bd3fc, f61f91c0a, and b516638b0, and 18ffae5d2 changes only the Linux SMB recheck limit, so this is the timing of the test.

Cause: the test acquires with timeout=0.04. acquire_xflock raises LockTimeoutError when the deadline has passed, before it calls on_contention. On a slow runner the first attempt alone takes more than 40 ms, so the callback never runs. The library behaves as documented.

Smallest fix, test only: a longer timeout and a callback that sleeps past it, for example timeout=0.5 and time.sleep(0.6), with the upper bound on the elapsed time raised to match. Check the TypeScript S9 test for the same pattern. Do not skip the test and do not re-run the job to get it green.
