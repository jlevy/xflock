---
type: is
id: is-01mapa0wskwn6319ve5pcb3h1w
title: "TypeScript: refuse an unpaired surrogate in a parent directory name"
kind: bug
status: in_progress
priority: 3
version: 3
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
hold: null
hold_until: null
created_at: 2026-12-25T09:55:26.131Z
updated_at: 2026-12-25T12:09:42.568Z
started_at: 2026-12-25T12:09:42.134Z
---
validateLockPath accepts it; Node would encode it as U+FFFD, a different name. Rust refuses such a path on Windows. Found while fuzzing for PR #13.

## Notes

In work since 2026-12-25 12:20 UTC, for a sixth PR stacked on #13. Being worked on by a sub-agent; do not start it a second time. #8 to #13 do not wait for it.
