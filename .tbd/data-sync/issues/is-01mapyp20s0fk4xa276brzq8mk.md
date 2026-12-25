---
type: is
id: is-01mapyp20s0fk4xa276brzq8mk
title: Refuse a lock on a FUSE mount on Linux with a clear error
kind: task
status: closed
priority: 1
version: 2
labels: []
dependencies: []
parent_id: is-01mapyafe9ccwjexf9atg1pbqm
created_at: 2026-12-25T15:56:31.129Z
updated_at: 2026-12-25T16:57:24.715Z
closed_at: 2026-12-25T16:57:24.715Z
close_reason: "Done in PR #16 (https://github.com/jlevy/xflock/pull/16), in all three languages. CI on macOS and Windows is followed on the PR."
resolution: null
duplicate_of: null
---
Decided by the coordinating agent, by the rule to accept less before a release. Linux: statfs type 0x65735546 of the parent directory covers fuse, fuse.<name>, fuseblk and virtiofs; one comparison, and all three languages read this value already. The error names the mount as FUSE and says that xflock does not support it. macOS and Windows: documentation only, because the type name there is not reliable. A help, not a guarantee: an overlay on top of FUSE is not recognized. Documentation: say disks and named volumes inside a VM or container instead of VM/container volumes; three lists: supported, planned (virtiofs with virtiofsd), not supported.
