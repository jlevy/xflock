---
type: is
id: is-01maqbvgzafgzsfj02mp3dky26
title: "Address Review A on #16 (from the owner's account, 2026-12-25)"
kind: task
status: in_progress
priority: 1
version: 3
delegate: antigravity-1138dfab@spud10.local
labels: []
dependencies: []
parent_id: is-01maq7y7wnqx8k01y0svnh3w51
hold: null
hold_until: null
created_at: 2026-12-25T19:46:41.770Z
updated_at: 2026-12-25T20:41:55.538Z
started_at: 2026-12-25T20:04:06.348Z
---
Review 6510003768 at b39ff0a; the reviewer checked that A1 to A10 are still open at fb1ccab. Decisions: A4: one flat grammar for the record in all three languages, for all versions of the record. A6: no code; the reference says it, because the other user could not acquire the lock before either. A8: the label becomes xflock/v1 everywhere, also in the hash of the machine ID, because nothing is released. Code: work/r16-code (A2, A3, A4, A7), then A1 and A9 after the rebase on #15. Docs: A5, A6, A8, A10. A security review (Review B) is announced and not posted yet.

## Notes

Status 2026-12-25 20:45 UTC. The Claude Code session that drives the stack does these fixes; please do not fix them in parallel. A follow-up review is welcome once #16 says that it is ready.
Pushed to #16 (head ea95289): A1 and A9 (ea95289), A2, A3, A4, A7 (abe74de to a0dd3bd), A5, A6, most of A8 and A10 (46a30a5).
Left: the Linux SMB change (xf-4n3p: never look into a held lock there), the open point of A10 (transient EIO at the second look of a release), the label xflock/v1 and the line counts (A8). Then the dispositions go on the PR.
Declined in A1: a check for a symlink at <lock> after the publish, and a different timestamp call in Python on Windows. The path is checked once (spec section 1), and whoever can replace <lock> can also remove it.
