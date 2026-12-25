---
type: is
id: is-01manz0n4apq653n2jgtm8cp14
title: Python README install lines name an unpublished package; install from source until first release
kind: bug
status: in_progress
priority: 1
version: 3
delegate: claude-code@vm
labels: []
dependencies: []
hold: null
hold_until: null
created_at: 2026-12-25T06:43:03.946Z
updated_at: 2026-12-25T12:09:46.133Z
started_at: 2026-12-25T06:43:14.708Z
---
python/README.md. Restore the registry install lines when the first release is published. TypeScript README on PR #11 has the same lines.

## Notes

PR #14 changes the install lines on main and waits for the owner's OK to merge. #8 to #13 carry their own README text. Restore the registry install lines at the first release.
