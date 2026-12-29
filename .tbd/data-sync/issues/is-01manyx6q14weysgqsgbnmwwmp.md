---
type: is
id: is-01manyx6q14weysgqsgbnmwwmp
title: "PR #11 B12: Stage pruning follows the client's clock, not the server's"
kind: bug
status: closed
priority: 3
version: 4
spec_path: docs/project/specs/active/plan-2026-12-28-v03-f02-container-format.md
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
review: null
created_at: 2026-12-25T06:41:10.881Z
updated_at: 2026-12-29T02:19:32.701Z
closed_at: 2026-12-29T02:19:32.701Z
close_reason: "Implemented f02 container format, Issue #36 ergonomics, and backlog bugfixes across Python, Rust, and TypeScript with 100% passing unit, fault, coverage, and 3-way packaged conformance/interop suites."
resolution: null
duplicate_of: null
---
Severity: Low. Where: `typescript/src/fs.ts:1016`. PR #11, review https://github.com/jlevy/xflock/pull/11#pullrequestreview-6503013153

## Notes

Documented on #11 and #13: on a network file system the client clock must be within 300 seconds of the server's. Left to do: take the pruning anchor from file-system time. All three ports would have to change together.
