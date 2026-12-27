---
type: is
id: is-01maphkt4bhbg3p8sn2cqqhca8
title: Rehearse release.yml on main before the first tag
kind: task
status: open
priority: 1
version: 5
spec_path: null
labels: []
dependencies: []
parent_id: null
created_at: 2026-12-25T12:08:06.027Z
updated_at: 2026-12-27T16:40:18.355Z
---
release.yml has never run, not even as a rehearsal, and the multi-host network job has never run on GitHub (it is skipped on pull requests). Run the workflow by hand on main without `publish`; it uploads nothing. Steps: docs/publishing.md.

## Notes

PR stack #8–#17 is merged on main; ready to rehearse release.yml (workflow_dispatch, publish=false) on main per docs/publishing.md before tagging v0.1.0.
