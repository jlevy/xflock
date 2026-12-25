---
type: is
id: is-01mapxzdnzb0m07pc8ep2nssta
title: Pruning an old stage may move a live lock on SMB and Windows
kind: bug
status: closed
priority: 1
version: 6
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
created_at: 2026-12-25T15:44:09.406Z
updated_at: 2026-12-25T17:50:02.300Z
closed_at: 2026-12-25T17:50:02.300Z
close_reason: "Done in PR #16, in all three languages; CI on macOS, Windows, NFS and SMB is followed on the PR."
resolution: null
duplicate_of: null
---
Suspected from reading, not shown by a run. A waiter renames a stage that was not refreshed for 300 s to clean-X. On SMB and Windows a rename acts on the opened directory and not on its path. If the stage's owner was only suspended and publishes in the same instant, the prune could move the directory after it has become <lock>, and a second process could acquire. The SMB study tests this. The new design must exclude it.

## Notes

Corrected: the race as first reported cannot happen. All three ports prune only right after their own publish, so the pruner holds the lock and no stage can be published meanwhile. Checked in the code. A rarer case is real on Samba: the server holds a publish rename back while the holder prunes that stage and releases; the rename then answers OK and <lock> is empty. Fix, with the writer for PR #16: the spec says that only a holder prunes; after a publish the process sets the timestamp of its own record in <lock>, and if the record is not there it has not acquired; retention 1 h, fixed. No share modes and no clock rule. The Windows workflow and its script can be removed.
