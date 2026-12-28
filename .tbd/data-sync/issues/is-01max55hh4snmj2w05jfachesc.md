---
type: is
id: is-01max55hh4snmj2w05jfachesc
title: "Phase 2a: docs/xflock-cli.md contract and Python zero-dependency CLI (run, inspect, release)"
kind: feature
status: closed
priority: 1
version: 4
spec_path: docs/project/specs/active/plan-2026-12-27-post-v01-ergonomics-and-cli.md
delegate: antigravity-0f4aca5e@spud10.local
labels: []
dependencies:
  - type: blocks
    target: is-01max55hw4768cqrddp65y9phe
parent_id: is-01mawzran20y5n0j5et9a0brh8
hold: null
hold_until: null
review: null
created_at: 2026-12-28T01:45:16.578Z
updated_at: 2026-12-28T04:30:52.615Z
started_at: 2026-12-28T03:21:31.438Z
closed_at: 2026-12-28T04:30:52.615Z
close_reason: "Implemented and verified green across all 31 CI, Windows/macOS/Linux CLI conformance, and network-FS checks in stacked Phase 2 PR #28"
resolution: null
duplicate_of: null
---
Write docs/xflock-cli.md and implement python/src/xflock/_cli.py, __main__.py, and [project.scripts] xflock entry point with EX_USAGE (64), strict decimal grammar + allow_abbrev=False, 4-phase signal table, SIGCHLD reset, inherited SIG_IGN preservation, close_fds=False, POSIX WCE, Windows custom CTRL_C_EVENT + signed 32-bit exit + .cmd guidance, xflock-cli/v1 JSON (released: true/false/null, status: null on exit 74), escaped text output with lock age, and xflock VERSION (python).
