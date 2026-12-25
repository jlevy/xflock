---
type: is
id: is-01maprgpx36brbw3vv36xnemqw
title: Keep the sidecar directory .<name>.locktmp once it exists
kind: task
status: closed
priority: 1
version: 5
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
hold: null
hold_until: null
created_at: 2026-12-25T14:08:44.451Z
updated_at: 2026-12-25T17:50:02.293Z
started_at: 2026-12-25T16:57:25.057Z
closed_at: 2026-12-25T17:50:02.292Z
close_reason: "Done in PR #16, in all three languages; CI on macOS, Windows, NFS and SMB is followed on the PR."
resolution: null
duplicate_of: null
---
R1. XF-LAY-02 lets it vanish and be removed when empty, which needs retry loops, a workaround for stale client caches, 11 faults and about 24 Python tests. Tighter: once created it stays. Visible to users: one empty hidden directory per lock name. Waits for the owner. Report: https://github.com/jlevy/xflock/pull/15#issuecomment-8068314083

## Notes

Decided by the coordinating agent, which the owner has authorized for single cases: do it. The owner: "If you understand the principle here, and the need for reducing the complexity and maintaining the value of a library like this, then you don't need to ask my decision on each case, because it will be obvious."
