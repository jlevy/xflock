---
type: is
id: is-01mapyafe9ccwjexf9atg1pbqm
title: Choose the file systems of v0.1, and name the others as planned or not supported
kind: task
status: closed
priority: 1
version: 11
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
child_order_hints:
  - is-01mapyp20s0fk4xa276brzq8mk
  - is-01maq275fpdwd7243ddwhf3k9h
  - is-01maq7y76x1emdz6dnptk5r0jw
  - is-01maq7y7j63w2v755pr14ca3yy
  - is-01maqdfqw1ywp4vshr7p5r7egj
review: null
created_at: 2026-12-25T15:50:11.657Z
updated_at: 2026-12-27T16:39:27.451Z
closed_at: 2026-12-27T16:39:27.451Z
close_reason: "Completed on 2026-12-25; v0.1 filesystem-scope decisions landed in PR #16 (ec37fc0), PR #17 (0e3fe92), and the v0.1 release docs refresh (xf-v60c). Post-v0.1 follow-ups remain tracked under xf-kw0u (xf-qk1x, xf-xdi3, xf-vhii)."
resolution: null
duplicate_of: null
---
The owner wants a stable first release as fast as possible: file systems may be excluded from v0.1 and marked for later. Three lists in the documentation: supported in v0.1; planned (common and reliable, but it needs code or tests of its own); not supported. Rule: v0.1 supports what works with the one common design without a special case. If SMB needs special cases, it is planned and not in v0.1. The studies answer by 16:45 UTC on 2026-12-25.

## Notes

Decided for v0.1. NFS: protocol as today, sidecar permanent, timestamp refresh stays (without it one of six required lines failed in CI job 160198272837: an acquire timed out after 8 s; no wrong lock decision). SMB: in; waiters and release no longer list <lock> in the ordinary cycle on Linux SMB; the final Python version is being built and measured (stalls, false ENOENT, kernel hang xf-4n3p). FUSE and 9p: out; virtiofs with virtiofsd planned.
