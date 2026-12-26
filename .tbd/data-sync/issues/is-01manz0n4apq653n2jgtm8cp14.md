---
type: is
id: is-01manz0n4apq653n2jgtm8cp14
title: Python README install lines name an unpublished package; install from source until first release
kind: bug
status: open
priority: 1
version: 4
delegate: claude-code@vm
labels: []
dependencies: []
hold: null
hold_until: null
created_at: 2026-12-25T06:43:03.946Z
updated_at: 2026-12-26T04:43:01.144Z
started_at: 2026-12-25T06:43:14.708Z
---
python/README.md. Restore the registry install lines when the first release is published. TypeScript README on PR #11 has the same lines.

## Notes

PR #14 merged into main at 2af6e1b; all three package READMEs (python/, rust/, typescript/) now instruct install-from-source until the first release. Keep open to restore registry install commands when tagging v0.1.0.
