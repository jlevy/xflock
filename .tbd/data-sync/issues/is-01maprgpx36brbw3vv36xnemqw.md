---
type: is
id: is-01maprgpx36brbw3vv36xnemqw
title: Keep the sidecar directory .<name>.locktmp once it exists
kind: task
status: open
priority: 1
version: 2
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
created_at: 2026-12-25T14:08:44.451Z
updated_at: 2026-12-25T15:12:11.910Z
---
R1. XF-LAY-02 lets it vanish and be removed when empty, which needs retry loops, a workaround for stale client caches, 11 faults and about 24 Python tests. Tighter: once created it stays. Visible to users: one empty hidden directory per lock name. Waits for the owner. Report: https://github.com/jlevy/xflock/pull/15#issuecomment-8068314083

## Notes

Tentative decision by the coordinating agent under the decisions grant, not yet confirmed by the owner: do it, as a separate commit in the PR on top of #15, so that it is easy to drop.
