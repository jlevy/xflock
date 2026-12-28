---
type: is
id: is-01max4t8k2h8rwf9eqc4t43qmk
title: "Deferred: delegated-PID acquire API and xflock acquire --pid <PID> CLI subcommand"
kind: feature
status: open
priority: 3
version: 1
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-28T01:39:06.977Z
updated_at: 2026-12-28T01:39:06.977Z
---
From PR #25 A2/A3/B3/C4/D2/D3: deferred out of v0.2.0 per both Astra and Fable recommendations (and C14 self-re-exec xflock run pattern). Before implementing, requires: (1) spec update defining owner vs writer for same-user same-namespace PIDs (C4), (2) narrow library operation with exact local start-time comparison and Rust Drop disarm (A2), (3) full rollback on active+unsettled tokens and EPIPE/closed-stdout handling (B3), (4) shell recipes with || exit, non-empty token check, , dash signal traps, and Git Bash /proc/$$/winpid check (A3/D2/D3).
