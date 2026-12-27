---
type: is
id: is-01mapy5vnje9f7cgv4k24d5g2c
title: Loosen the requirements that the senior review found to be chosen, not inherent
kind: task
status: closed
priority: 2
version: 5
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
review: null
created_at: 2026-12-25T15:47:40.337Z
updated_at: 2026-12-27T16:39:28.179Z
closed_at: 2026-12-27T16:39:28.179Z
close_reason: "Completed in PR #16 (ec37fc0) and PR #17 (0e3fe92): permanent sidecar, strict age/name pruning (XF-PRN-02/03/04), aligned Windows path and Linux /proc grammars, and pre-v0.1 requirement tightening. Deferred post-v0.1 tooling cleanup (xf-m8n7) moved under xf-kw0u."
resolution: null
duplicate_of: null
---
Report with corrections: https://github.com/jlevy/xflock/pull/15#issuecomment-8070285391. Without the design: NAM-04 (refuse C:name and \name on Windows). With or after the design (xf-vkkn): LAY-02 and RET-02 (permanent sidecar, no direct unlink), PUB-03 (check once for links), PRN-03 and PRN-04 (prune by name and age), INS-04 (one state for unreadable). LIV-02 margin with TOK-02: only after a check of its own, because it is a safety net for cloned machines.

## Notes

Done in PR #16: LAY-02, PRN-03/04, the timeout term, NAM-04, PUB-03 (links checked once), and no comparison of inode numbers. RET-02 stays for a full disk only. INS-04 left out: merging "unexpected" and "io_error" would remove the public state "invalid" and its advice. Open, after v0.1 or with a check of its own: LIV-02 margin with TOK-02.
