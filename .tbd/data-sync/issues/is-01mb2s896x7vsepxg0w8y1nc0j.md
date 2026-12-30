---
type: is
id: is-01mb2s896x7vsepxg0w8y1nc0j
title: Run the multi-host NFS lab on main before releasing v0.3.0
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
created_at: 2026-12-30T06:12:30.044Z
updated_at: 2026-12-30T06:12:36.306Z
closed_at: 2026-12-30T06:12:36.306Z
close_reason: "Not needed: release.yml already runs verify-network-fs.yml, multi-host job included, and waits for it before publishing (docs/publishing.md)."
resolution: null
duplicate_of: null
---
Last passed at b8a5bd3fc (run 52593985963, workflow_dispatch). The library changed after that (18 lines added, 11 removed in the three ports), and pull_request runs skip this job. Dispatch 'Verify Network Filesystems (NFS & SMB)' on main at or after 5d1f7dce2.
