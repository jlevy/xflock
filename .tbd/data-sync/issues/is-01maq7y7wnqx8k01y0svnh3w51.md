---
type: is
id: is-01maq7y7wnqx8k01y0svnh3w51
title: "Correctness review of #15 and #16 before the merge"
kind: task
status: in_progress
priority: 1
version: 5
delegate: antigravity-1138dfab@spud10.local
labels: []
dependencies: []
parent_id: is-01makt5gyqdj4v474s33pvxn8k
child_order_hints:
  - is-01maqbbgvab3has0aj12xqry44
  - is-01maqbvgzafgzsfj02mp3dky26
hold: null
hold_until: null
created_at: 2026-12-25T18:38:16.469Z
updated_at: 2026-12-25T21:36:58.885Z
started_at: 2026-12-25T20:04:06.685Z
---
Both are drafts and have had no review yet. Two reviews are wanted: correctness of the lock logic, and simplicity (docs/development.md, "Stability Without Overengineering"). Post them as reviews on the PRs, answer every finding, then take the PRs out of draft.

The owner asked for Fable for all reviews. Its monthly limit is used up until 2026-12-28, 06:00 UTC. The owner has been asked whether a review by Opus is enough until then; no answer yet.

Start after the SMB change (xf-4n3p, xf-ntc6) is in #16. Points to look at: the rules in the bead with the tested SMB version; the comparisons of inode numbers that remain, because the Linux SMB client can switch off the server's numbers; the full-disk release (XF-RET-02); start times and boot IDs on macOS.

## Notes

2026-12-25: #16 is at ff38664, CI fully green. The Claude Code session has started a review (strong Opus agent, Fable is not available until Dec 28) of 291e07e..ff38664, that is the Linux SMB change, its merge with 2951234, and the last look at the deadline from ea95289. It will be posted on #16 as a formal review.
