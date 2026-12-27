---
type: is
id: is-01maphkk2e0xhw7sz2mxc7n3xj
title: "Reference: design decisions behind the review fixes of PRs #8 to #13"
kind: task
status: closed
priority: 2
version: 21
spec_path: docs/project/specs/done/plan-2026-12-24-cross-language-conformance-and-ports.md
labels: []
dependencies: []
parent_id: is-01makt5gyqdj4v474s33pvxn8k
child_order_hints:
  - is-01maphkkawc2r5wf5zd6ref4zv
  - is-01maphkkmcsvdw387wkfntvh3e
  - is-01maphkkwndq6wmv7t8591facy
  - is-01maphkm5xrbdqmkw1vpwqgvdw
  - is-01maphkmfmshcb8hfmedh29jmm
  - is-01maphkmrfwn5ymmysgf8hfx0k
  - is-01maphkn1z47g5b67pc1hjdeza
  - is-01maphknbczzgsd6g29je7bzgt
  - is-01maphknmnh6phnpghg3ndjmps
  - is-01maphknxjh7jdawjghb7jw2z9
  - is-01maphkp6y2jvg284j5agjc9ys
  - is-01maphkpfmyagwsv9hrkmzecv5
  - is-01maphkps0m3nkv0v8x1jmmk8y
  - is-01maphkq42gx9qcvn810bq616n
  - is-01maphkqdzkyf3cb51n6qhh0ae
  - is-01maphkqqzs3yfvmvf2tshm05q
  - is-01maphkr1vqaywq6cn04fw9c5t
  - is-01maphkrbenesb9fh17xrdsm0b
review: null
created_at: 2026-12-25T12:07:58.798Z
updated_at: 2026-12-27T16:39:31.661Z
closed_at: 2026-12-27T16:39:28.878Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
Why the fixes of Reviews A, B and C look the way they do. One child bead per topic; each holds the full decision with its trade-offs.

Trade-off order used everywhere: never two holders; never strand a lock; never lose diagnostics; then simplicity.
Line numbers in the children refer to the heads of that day. The specification, the code and the PR replies are authoritative where they differ.

Where the code departs from these texts:
- Python also refuses a Windows path on a drive that is not a letter, and a bare server (#11 C4).
- A port that cannot judge holders runs its Tier 2 scenarios up to the reclaim step instead of declining them (#13 C2).
- `localHost` in TypeScript returns an empty string for a name that is not UTF-8 (#11 B16).
- `make check` runs the fuzzer with 1400 cases, and 140 for its self-test.
