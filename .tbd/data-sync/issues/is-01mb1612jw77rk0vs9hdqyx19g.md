---
type: is
id: is-01mb1612jw77rk0vs9hdqyx19g
title: "S2: clean leaves a container without its marker when rmdir fails"
kind: bug
status: open
priority: 2
version: 2
labels:
  - review-s
  - pr-40
  - correctness
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T15:17:16.508Z
updated_at: 2026-12-29T15:45:31.294Z
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S2, owning layer pr-40, class: correctness.

clean unlinks the marker, then rmdir. If rmdir fails (a caller just staged, or no permission on the parent), the marker stays gone: later callers fail at once with not_a_lock and a dead holder is never reclaimed. Fix in all three ports: when rmdir fails, create the marker again and report not_empty for ENOTEMPTY. Correct docs/xflock-cli.md:50 (offline only).

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.

## Notes

Correction after Review A: if only the permission on the parent is missing, the emptied directory is adopted again by the next acquire, so that case is not permanent. The lasting damage needs a caller that staged at the same time. Keep the original error when the marker is restored.
