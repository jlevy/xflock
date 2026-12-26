---
type: is
id: is-01mapa0wskwn6319ve5pcb3h1w
title: "TypeScript: refuse an unpaired surrogate in a parent directory name"
kind: bug
status: closed
priority: 3
version: 7
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
hold: null
hold_until: null
created_at: 2026-12-25T09:55:26.131Z
updated_at: 2026-12-26T04:52:13.935Z
started_at: 2026-12-25T12:09:42.134Z
closed_at: 2026-12-26T04:52:11.529Z
close_reason: "Merged into main on 2026-12-26 with PRs #8 to #17; CI green at 0e3fe92."
resolution: null
duplicate_of: null
review: null
---
validateLockPath accepts it; Node would encode it as U+FFFD, a different name. Rust refuses such a path on Windows. Found while fuzzing for PR #13.

## Notes

In work on PR #15 (draft, on top of #13). A sub-agent has it; do not start it a second time.
