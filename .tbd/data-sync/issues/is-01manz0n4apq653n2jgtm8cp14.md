---
type: is
id: is-01manz0n4apq653n2jgtm8cp14
title: Restore registry install lines in Python, Rust, and TypeScript READMEs when tagging v0.1.0
kind: bug
status: in_progress
priority: 1
version: 7
delegate: antigravity-0f4aca5e@spud10.local
labels: []
dependencies: []
hold: null
hold_until: null
created_at: 2026-12-25T06:43:03.946Z
updated_at: 2026-12-27T20:24:04.716Z
started_at: 2026-12-25T06:43:14.708Z
---
python/README.md. Restore the registry install lines when the first release is published. TypeScript README on PR #11 has the same lines.

## Notes

All three READMEs on main say to install from source (#14 merged). Left: restore the normal install lines together with the first release; verify_release_plan.py rejects a tag while a README still says that there is no release.
