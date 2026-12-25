---
type: is
id: is-01manyxk5vts5e15pdcx0qc98n
title: "PR #13 B20: Each language has two Layer 0 harnesses that compute the same answers"
kind: bug
status: open
priority: 3
version: 2
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T06:41:23.643Z
updated_at: 2026-12-25T12:09:37.594Z
---
Severity: Post-merge (simplify). Where: `conformance/diff_fuzz.py:1380`. PR #13, review https://github.com/jlevy/xflock/pull/13#pullrequestreview-6503041648

## Notes

Left to do: make the fuzz evaluator the one Layer 0 adapter per language and move the vectors over one family at a time.
