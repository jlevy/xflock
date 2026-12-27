---
type: is
id: is-01maqdfqw1ywp4vshr7p5r7egj
title: Take over the lock of a dead holder on Linux SMB mounts
kind: feature
status: open
priority: 3
version: 2
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T20:15:12.769Z
updated_at: 2026-12-27T16:39:30.849Z
---
Planned, not in v0.1. On Linux SMB xflock does not look into a held lock, because a listing can deadlock the client and opening the record can stall (measured, see xf-4n3p). Idea: the holder keeps a copy of its record in .<name>.locktmp/, whose scan is safe; a waiter reads that copy and checks <lock>/owner-<token>.json with lstat only. Costs one file per acquire; older versions are not affected.
