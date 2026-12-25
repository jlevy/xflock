---
type: is
id: is-01mapxzdnzb0m07pc8ep2nssta
title: Pruning an old stage may move a live lock on SMB and Windows
kind: bug
status: open
priority: 1
version: 4
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
created_at: 2026-12-25T15:44:09.406Z
updated_at: 2026-12-25T17:03:48.470Z
---
Suspected from reading, not shown by a run. A waiter renames a stage that was not refreshed for 300 s to clean-X. On SMB and Windows a rename acts on the opened directory and not on its path. If the stage's owner was only suspended and publishes in the same instant, the prune could move the directory after it has become <lock>, and a second process could acquire. The SMB study tests this. The new design must exclude it.

## Notes

Decided. The study went through every rename and delete of the protocol in all three languages: only one place can lose a lock, the rename of an expired stage by a pruner against the publish by its owner. Fix, with the writer now, for PR #16: (a) Python and Rust on Windows open the stage without delete sharing for this rename, as the retire rename does (exclusion shown on NTFS, on a Windows share and on Samba); TypeScript on Windows cannot do this and leaves the stages of other processes alone; (b) no publish of a stage that was not touched for half the retention time, by the monotonic and by the wall clock; retention 1 h, fixed. What remains: a Linux or macOS client that prunes on a Windows server, clocks more than 30 minutes apart, and a gap of one request.
