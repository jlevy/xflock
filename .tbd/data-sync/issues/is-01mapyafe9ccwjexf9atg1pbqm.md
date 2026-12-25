---
type: is
id: is-01mapyafe9ccwjexf9atg1pbqm
title: Choose the file systems of v0.1, and name the others as planned or not supported
kind: task
status: open
priority: 1
version: 4
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
child_order_hints:
  - is-01mapyp20s0fk4xa276brzq8mk
created_at: 2026-12-25T15:50:11.657Z
updated_at: 2026-12-25T16:02:13.394Z
---
The owner wants a stable first release as fast as possible: file systems may be excluded from v0.1 and marked for later. Three lists in the documentation: supported in v0.1; planned (common and reliable, but it needs code or tests of its own); not supported. Rule: v0.1 supports what works with the one common design without a special case. If SMB needs special cases, it is planned and not in v0.1. The studies answer by 16:45 UTC on 2026-12-25.

## Notes

NFS decided from the sources: v0.1 keeps the protocol; no way found to two holders, a stolen live lock or a lock stuck for good with a hard mount. Change: the sidecar stays once it exists (xf-19rs). In: NFS v3, v4.1, v4.2 with `hard`, Linux server. Untested: v4.0, other servers, macOS clients. Not supported: soft and softerr, async exports, 9p (no evidence that it is reliable; it costs a rule of its own). Being checked in CI: our loopback layout mounts one export twice as one client, which users rarely do and which caused most stale-view rules; with two real clients these rules may go. SMB: in by default, validation running. FUSE: see xf-72l3.
