---
type: is
id: is-01mapy5vnje9f7cgv4k24d5g2c
title: Loosen the requirements that the senior review found to be chosen, not inherent
kind: task
status: open
priority: 2
version: 3
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
created_at: 2026-12-25T15:47:40.337Z
updated_at: 2026-12-25T18:38:17.207Z
---
Report with corrections: https://github.com/jlevy/xflock/pull/15#issuecomment-8070285391. Without the design: NAM-04 (refuse C:name and \name on Windows). With or after the design (xf-vkkn): LAY-02 and RET-02 (permanent sidecar, no direct unlink), PUB-03 (check once for links), PRN-03 and PRN-04 (prune by name and age), INS-04 (one state for unreadable). LIV-02 margin with TOK-02: only after a check of its own, because it is a safety net for cloned machines.

## Notes

State: LAY-02, PRN-03/04 and the timeout term are done in PR #16. RET-02 stays, but only for a full disk (ENOSPC, EDQUOT): on a full XFS or btrfs the retire rename fails and the unlink works, tried on loop images. NAM-04 done. Left for v0.1, only if cheap with the SMB port: PUB-03 (check links once) and INS-04 (one state). Open: LIV-02 margin with TOK-02, only after a check of its own.
