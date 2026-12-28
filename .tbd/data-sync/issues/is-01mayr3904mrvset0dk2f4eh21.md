---
type: is
id: is-01mayr3904mrvset0dk2f4eh21
title: Deflake test_linux_smb_failed_acquire_shares_one_limit_for_its_cleanup on macOS CI
kind: bug
status: closed
priority: 3
version: 3
spec_path: docs/project/specs/active/plan-2026-12-28-v03-f02-container-format.md
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
review: null
created_at: 2026-12-28T16:35:19.654Z
updated_at: 2026-12-28T21:29:42.881Z
closed_at: 2026-12-28T21:29:42.881Z
close_reason: Deflaked test_linux_smb_failed_acquire_shares_one_limit_for_its_cleanup by recording start time inside interrupted() with fsync=False
resolution: null
duplicate_of: null
---
Seen on macos-latest Python 3.11 job 161863682065 (PR #32): python/tests/test_xflock.py:9081 asserted time.monotonic() - began < 1.0 when _SMB_LEAKED_HANDLE_WAIT_S=0.5, measuring 1.23s because began was recorded before acquire_xflock() (including macOS F_FULLFSYNC and ioreg/df subprocess latency). Record began inside interrupted() or use a fake clock / tighter cleanup-only measurement.
