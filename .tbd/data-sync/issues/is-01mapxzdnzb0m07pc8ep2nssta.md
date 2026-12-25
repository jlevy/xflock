---
type: is
id: is-01mapxzdnzb0m07pc8ep2nssta
title: Pruning an old stage may move a live lock on SMB and Windows
kind: bug
status: open
priority: 1
version: 2
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
created_at: 2026-12-25T15:44:09.406Z
updated_at: 2026-12-25T16:19:36.031Z
---
Suspected from reading, not shown by a run. A waiter renames a stage that was not refreshed for 300 s to clean-X. On SMB and Windows a rename acts on the opened directory and not on its path. If the stage's owner was only suspended and publishes in the same instant, the prune could move the directory after it has become <lock>, and a second process could acquire. The SMB study tests this. The new design must exclude it.

## Notes

Result of the study: the hole is real but narrow. Shown on Samba 4.19.5 and 4.23.6 with a client that sends open and rename as two requests, as a Windows client does; on NTFS and Windows servers by reading only, a CI job will show it. A Linux client on Samba did not show it in 600 races. Conditions: the live owner of a waiting stage did not refresh it for 300 s (computer asleep, or clocks apart by more than 225 s), and it publishes between the open and the rename of another process that prunes it. Then two holders are possible. Fix: (a) on Windows the pruner opens the stage without delete sharing, as the retire rename does; (b) an acquirer never publishes a stage that it did not refresh in time, by a clock that also runs while the computer sleeps (the present refresh uses a clock that stops on Linux and macOS). Blocks v0.1.
