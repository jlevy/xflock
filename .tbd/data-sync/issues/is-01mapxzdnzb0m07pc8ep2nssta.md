---
type: is
id: is-01mapxzdnzb0m07pc8ep2nssta
title: Pruning an old stage may move a live lock on SMB and Windows
kind: bug
status: open
priority: 1
version: 3
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
created_at: 2026-12-25T15:44:09.406Z
updated_at: 2026-12-25T16:40:31.403Z
---
Suspected from reading, not shown by a run. A waiter renames a stage that was not refreshed for 300 s to clean-X. On SMB and Windows a rename acts on the opened directory and not on its path. If the stage's owner was only suspended and publishes in the same instant, the prune could move the directory after it has become <lock>, and a second process could acquire. The SMB study tests this. The new design must exclude it.

## Notes

Confirmed on Windows by CI job 160191217011: on NTFS and on a share to localhost, two renames of one directory started together both succeed in 91 to 99 % of 2000 rounds, and the published lock is gone in 30 to 44 %. With a pruner that opens the stage without delete sharing: 0 double successes, and the two exclude each other in both orders. Still rare in xflock, because a live waiter must have left its stage without a refresh for 300 s. Fix: (a) as tested, in all three languages; (b) no publish of a stage that was not refreshed in time, by a clock that runs while the computer sleeps. To check: every other rename of the protocol in which two processes can name the same source. When the fix has its own Windows test, remove verify-windows-rename.yml and its script. Blocks v0.1.
