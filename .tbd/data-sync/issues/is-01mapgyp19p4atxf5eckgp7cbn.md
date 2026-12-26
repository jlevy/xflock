---
type: is
id: is-01mapgyp19p4atxf5eckgp7cbn
title: "Differential fuzzer: cover the operations it never calls"
kind: task
status: closed
priority: 3
version: 7
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
hold: null
hold_until: null
created_at: 2026-12-25T11:56:33.705Z
updated_at: 2026-12-26T04:52:13.974Z
started_at: 2026-12-25T12:09:44.379Z
closed_at: 2026-12-26T04:52:11.531Z
close_reason: "Merged into main on 2026-12-26 with PRs #8 to #17; CI green at 0e3fe92."
resolution: null
duplicate_of: null
review: null
---
Remainder of #13 B1, item 4. Add families for the file-name recognizers, the fdinfo and file-system-type parsers, win_drive_root, the local-file-system classifiers, the serializer, NaN and infinite liveness inputs and lock_name; and the /proc sign, underscore and whitespace spellings once xf-9m3b aligns the grammar.

## Notes

In work on PR #15 (draft, on top of #13). A sub-agent has it; do not start it a second time.
