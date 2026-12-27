---
type: is
id: is-01maphks7kg6hda4ad48p0x2pc
title: "Review D (round 5) of #8, #9, #11, #12, #13: the commits after Review C"
kind: task
status: closed
priority: 1
version: 5
spec_path: docs/project/specs/done/plan-2026-12-24-cross-language-conformance-and-ports.md
delegate: claude-code@vm
labels: []
dependencies:
  - type: blocks
    target: is-01maphksh60g1cmqskwecqgvga
parent_id: is-01makt5gyqdj4v474s33pvxn8k
hold: null
hold_until: null
created_at: 2026-12-25T12:08:05.107Z
updated_at: 2026-12-27T16:39:31.661Z
started_at: 2026-12-25T12:10:17.687Z
closed_at: 2026-12-25T15:33:41.385Z
close_reason: "Done: fixes on #15 with CI green; dispositions for Review D posted on #8 to #13."
resolution: null
duplicate_of: null
---
Last review round. It covers only commits that Reviews A, B and C did not see:

- #8: the fixes of Review C, the rollback of a publish that ran but reported a refusal (XF-PUB-02), and the refusal of Windows paths without a usable drive.
- #9: the fixes of Review C, five faults for that rollback, and new Windows path vectors.
- #11: the commits marked (#11 C1) to (#11 C4). #12: (#12 C1) to (#12 C5), (#11 C1) and (#11 C4).
- #13: the commits marked (#13 C2) to (#13 C10), and the last fuzzer change.

Look hardest at the rollback rule in all three languages: can it remove a lock that someone else holds or that this call has returned, and can it still strand one silently?
Result: one formal review per PR, marked `tbd:review ... id=D ... round=5`. If the PR has none, this is still open and anyone can take it; one per PR is enough.
