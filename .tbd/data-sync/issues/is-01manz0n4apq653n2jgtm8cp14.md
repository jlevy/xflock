---
type: is
id: is-01manz0n4apq653n2jgtm8cp14
title: Restore registry install lines in Python, Rust, and TypeScript READMEs when tagging v0.1.0
kind: bug
status: closed
priority: 1
version: 8
delegate: antigravity-0f4aca5e@spud10.local
labels: []
dependencies: []
hold: null
hold_until: null
review: null
created_at: 2026-12-25T06:43:03.946Z
updated_at: 2026-12-27T20:36:36.177Z
started_at: 2026-12-25T06:43:14.708Z
closed_at: 2026-12-27T20:36:36.177Z
close_reason: "Merged PR #20 (f50bd1a): restored PyPI/crates.io/npm install commands in python/README.md, rust/README.md, and typescript/README.md and dated CHANGELOG.md for v0.1.0."
resolution: null
duplicate_of: null
---
python/README.md. Restore the registry install lines when the first release is published. TypeScript README on PR #11 has the same lines.

## Notes

All three READMEs on main say to install from source (#14 merged). Left: restore the normal install lines together with the first release; verify_release_plan.py rejects a tag while a README still says that there is no release.
