---
type: is
id: is-01maqbvgzafgzsfj02mp3dky26
title: "Address Review A on #16 (from the owner's account, 2026-12-25)"
kind: task
status: open
priority: 1
version: 1
labels: []
dependencies: []
parent_id: is-01maq7y7wnqx8k01y0svnh3w51
created_at: 2026-12-25T19:46:41.770Z
updated_at: 2026-12-25T19:46:41.770Z
---
Review 6510003768 at b39ff0a; the reviewer checked that A1 to A10 are still open at fb1ccab. Decisions: A4: one flat grammar for the record in all three languages, for all versions of the record. A6: no code; the reference says it, because the other user could not acquire the lock before either. A8: the label becomes xflock/v1 everywhere, also in the hash of the machine ID, because nothing is released. Code: work/r16-code (A2, A3, A4, A7), then A1 and A9 after the rebase on #15. Docs: A5, A6, A8, A10. A security review (Review B) is announced and not posted yet.
