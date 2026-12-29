---
type: is
id: is-01maqjadj481e2wn8kgjrjmpem
title: "Network harness: SIGKILL stress reports a false failure (holds=0) on slow machines"
kind: bug
status: closed
priority: 3
version: 5
spec_path: docs/project/specs/active/plan-2026-12-28-v03-f02-container-format.md
delegate: antigravity-d1e04d4b@spud10.local
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
hold: null
hold_until: null
review: null
created_at: 2026-12-25T21:39:41.252Z
updated_at: 2026-12-29T03:10:59.906Z
started_at: 2026-12-29T02:19:33.295Z
closed_at: 2026-12-29T03:10:59.906Z
close_reason: "Completed on feat/v03-f02-container-format (d8382aa): devtools harnesses/verifiers, companion docs, and SMB SIGKILL kill intervals updated and verified."
resolution: null
duplicate_of: null
---
On a slow machine (a small VM on a real Samba mount), `verify_network_fs.py` can report `sigkill-stress: FAIL holds=0 kills=113 overlaps=0`: workers are killed every 0.06-0.18 s, before one can finish a hold. It is not a fault of the library: with kills every 0.3-0.9 s the same mount gave 135-155 holds in 30 s and no overlap, before and after the SMB change. The CI jobs are far from this (118-417 holds per run at ff38664).

Possible fix: on Linux SMB pass kill_interval_min=0.3, kill_interval_max=0.9 to run_sigkill_stress in main, and let the CI job run longer, so that it still hits several holders.
