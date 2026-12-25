---
type: is
id: is-01mapa0wskwn6319ve5pcb3h1w
title: "TypeScript: refuse an unpaired surrogate in a parent directory name"
kind: bug
status: open
priority: 3
version: 1
labels: []
dependencies: []
created_at: 2026-12-25T09:55:26.131Z
updated_at: 2026-12-25T09:55:26.131Z
---
validateLockPath accepts it; Node would encode it as U+FFFD, a different name. Rust refuses such a path on Windows. Found while fuzzing for PR #13.
