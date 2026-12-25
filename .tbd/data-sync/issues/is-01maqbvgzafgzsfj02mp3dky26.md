---
type: is
id: is-01maqbvgzafgzsfj02mp3dky26
title: "Address Review A on #16 (from the owner's account, 2026-12-25)"
kind: task
status: closed
priority: 1
version: 7
delegate: antigravity-1138dfab@spud10.local
labels: []
dependencies: []
parent_id: is-01maq7y7wnqx8k01y0svnh3w51
hold: null
hold_until: null
created_at: 2026-12-25T19:46:41.770Z
updated_at: 2026-12-25T22:50:12.845Z
started_at: 2026-12-25T20:04:06.348Z
closed_at: 2026-12-25T22:50:12.845Z
close_reason: "Done on #16 at 4989851: Reviews A to E answered, Linux SMB change carried out, tested on real Samba and reviewed, CI green."
resolution: null
duplicate_of: null
---
Review 6510003768 at b39ff0a; the reviewer checked that A1 to A10 are still open at fb1ccab. Decisions: A4: one flat grammar for the record in all three languages, for all versions of the record. A6: no code; the reference says it, because the other user could not acquire the lock before either. A8: the label becomes xflock/v1 everywhere, also in the hash of the machine ID, because nothing is released. Code: work/r16-code (A2, A3, A4, A7), then A1 and A9 after the rebase on #15. Docs: A5, A6, A8, A10. A security review (Review B) is announced and not posted yet.

## Notes

2026-12-25 22:10 UTC: Reviews A to C are answered on #16. Review D (made at ff38664, posted on #16): 1 Medium, 3 Low, no way to two holders. fdbdf51 (from the owner's side) already fixes its D2, plus two other findings. The Claude Code session is fixing D1, D3 and D4 on top of fdbdf51; please do not fix them in parallel. The rest of A8 is in the pushed branch feat/layer8-v01-refinements.
