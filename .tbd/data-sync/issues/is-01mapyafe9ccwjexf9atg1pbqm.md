---
type: is
id: is-01mapyafe9ccwjexf9atg1pbqm
title: Choose the file systems of v0.1, and name the others as planned or not supported
kind: task
status: open
priority: 1
version: 6
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
child_order_hints:
  - is-01mapyp20s0fk4xa276brzq8mk
  - is-01maq275fpdwd7243ddwhf3k9h
created_at: 2026-12-25T15:50:11.657Z
updated_at: 2026-12-25T16:58:17.462Z
---
The owner wants a stable first release as fast as possible: file systems may be excluded from v0.1 and marked for later. Three lists in the documentation: supported in v0.1; planned (common and reliable, but it needs code or tests of its own); not supported. Rule: v0.1 supports what works with the one common design without a special case. If SMB needs special cases, it is planned and not in v0.1. The studies answer by 16:45 UTC on 2026-12-25.

## Notes

SMB decided: in v0.1 with the protocol of today. The study found no fundamental problem. On Linux 7.0 with Samba 4.23.6 defaults, waiters that only try the publish rename, or look at `<lock>` every 0.5 to 2 s, had no call over 1 s and almost no false ENOENT, against 10 and 1435 with a look before each attempt. Changes: quiet waiters, one rule for a failed publish rename, the kept sidecar, the pruning fix (xf-f3ei). The CI measurement of ordinary use still runs. NFS: v3, v4.1, v4.2 in; soft, async exports and 9p out. FUSE out, virtiofs planned.
