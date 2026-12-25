---
type: is
id: is-01mapyafe9ccwjexf9atg1pbqm
title: Choose the file systems of v0.1, and name the others as planned or not supported
kind: task
status: open
priority: 1
version: 3
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
child_order_hints:
  - is-01mapyp20s0fk4xa276brzq8mk
created_at: 2026-12-25T15:50:11.657Z
updated_at: 2026-12-25T15:56:31.129Z
---
The owner wants a stable first release as fast as possible: file systems may be excluded from v0.1 and marked for later. Three lists in the documentation: supported in v0.1; planned (common and reliable, but it needs code or tests of its own); not supported. Rule: v0.1 supports what works with the one common design without a special case. If SMB needs special cases, it is planned and not in v0.1. The studies answer by 16:45 UTC on 2026-12-25.

## Notes

The owner: do not remove the Samba support if it mostly works; reconsider only if there are fundamental, serious problems; validate. So SMB stays in v0.1 by default. To validate: (1) how often stalls and false errors occur in ordinary use on current Samba, not only under heavy contention with killed processes; (2) the smallest change that removes them; (3) whether the suspected loss of exclusion in pruning (xf-f3ei) is real. Known so far: never two holders in any run.
