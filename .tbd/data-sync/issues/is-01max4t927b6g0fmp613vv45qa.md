---
type: is
id: is-01max4t927b6g0fmp613vv45qa
title: "Optional (unscheduled): Rust and TypeScript CLI ports"
kind: feature
status: open
priority: 4
version: 2
spec_path: null
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-28T01:39:07.462Z
updated_at: 2026-12-28T11:42:06.997Z
---
From PR #25 Option A + C5/A4/A6/A10/C10: once v0.2.0 Python CLI contract settles in real use, port the CLI to Rust (src/bin/xflock/*, separate cancellation flag preserving LockOptions PartialEq per A10, Win32_System_Console) and TypeScript (src/cli.ts, tsdown resolveId plugin per C10, rejecting U+FFFD in POSIX paths per A4, explicit pure-Node Windows limits per A6).

## Notes

Owner note (2026-12-28): Python zero-dependency CLI (xflock / uvx xflock) already covers Linux, macOS, and Windows and CLI latency is dominated by filesystem syscalls and the wrapped child command, so Rust/TypeScript CLIs are not scheduled unless clear ecosystem demand emerges. Historical design notes live in docs/project/specs/done/plan-2026-12-27-post-v01-ergonomics-and-cli.md.
