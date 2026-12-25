---
type: is
id: is-01maphkt4bhbg3p8sn2cqqhca8
title: Rehearse release.yml on main before the first tag
kind: task
status: open
priority: 1
version: 1
labels: []
dependencies: []
parent_id: is-01makt5gyqdj4v474s33pvxn8k
created_at: 2026-12-25T12:08:06.027Z
updated_at: 2026-12-25T12:08:06.027Z
---
release.yml has never run, not even as a rehearsal, and the multi-host network job has never run on GitHub (it is skipped on pull requests). Run the workflow by hand on main without `publish`; it uploads nothing. Steps: docs/publishing.md.
