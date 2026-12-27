---
type: is
id: is-01maphkt4bhbg3p8sn2cqqhca8
title: Rehearse release.yml on main before the first tag
kind: task
status: closed
priority: 1
version: 7
spec_path: null
delegate: antigravity-0f4aca5e@spud10.local
labels: []
dependencies: []
parent_id: null
hold: null
hold_until: null
review: null
created_at: 2026-12-25T12:08:06.027Z
updated_at: 2026-12-27T18:43:44.713Z
started_at: 2026-12-27T18:32:40.906Z
closed_at: 2026-12-27T18:43:44.713Z
close_reason: "Rehearsal run 52153022191 on main (86d47c9) passed end to end: build-and-verify (5m16s, including byte-identical Rust repackage and 3-way packaged conformance), loopback NFSv4.2/4.1/3 (7m23s), SMB 3.0 (3m17s), disk formats (4m9s), and multi-host QEMU VM lab (10m42s)."
resolution: null
duplicate_of: null
---
release.yml has never run, not even as a rehearsal, and the multi-host network job has never run on GitHub (it is skipped on pull requests). Run the workflow by hand on main without `publish`; it uploads nothing. Steps: docs/publishing.md.

## Notes

PR stack #8–#17 is merged on main; ready to rehearse release.yml (workflow_dispatch, publish=false) on main per docs/publishing.md before tagging v0.1.0.
