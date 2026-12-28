---
type: is
id: is-01max4t927b6g0fmp613vv45qa
title: "v0.3.0: symmetric zero-dependency Rust and TypeScript CLIs (Phase 3)"
kind: feature
status: open
priority: 2
version: 1
spec_path: docs/project/specs/active/plan-2026-12-27-post-v01-ergonomics-and-cli.md
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-28T01:39:07.462Z
updated_at: 2026-12-28T01:39:07.462Z
---
From PR #25 Option A + C5/A4/A6/A10/C10: once v0.2.0 Python CLI contract settles in real use, port the CLI to Rust (src/bin/xflock/*, separate cancellation flag preserving LockOptions PartialEq per A10, Win32_System_Console) and TypeScript (src/cli.ts, tsdown resolveId plugin per C10, rejecting U+FFFD in POSIX paths per A4, explicit pure-Node Windows limits per A6).
