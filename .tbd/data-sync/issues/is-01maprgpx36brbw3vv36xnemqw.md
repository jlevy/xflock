---
type: is
id: is-01maprgpx36brbw3vv36xnemqw
title: Keep the sidecar directory .<name>.locktmp once it exists
kind: task
status: open
priority: 1
version: 3
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
created_at: 2026-12-25T14:08:44.451Z
updated_at: 2026-12-25T15:48:41.951Z
---
R1. XF-LAY-02 lets it vanish and be removed when empty, which needs retry loops, a workaround for stale client caches, 11 faults and about 24 Python tests. Tighter: once created it stays. Visible to users: one empty hidden directory per lock name. Waits for the owner. Report: https://github.com/jlevy/xflock/pull/15#issuecomment-8068314083

## Notes

Decided by the coordinating agent, which the owner has authorized for single cases: do it. The owner: "If you understand the principle here, and the need for reducing the complexity and maintaining the value of a library like this, then you don't need to ask my decision on each case, because it will be obvious."
