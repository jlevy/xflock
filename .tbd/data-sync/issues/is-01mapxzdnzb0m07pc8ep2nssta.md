---
type: is
id: is-01mapxzdnzb0m07pc8ep2nssta
title: Pruning an old stage may move a live lock on SMB and Windows
kind: bug
status: open
priority: 1
version: 1
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
created_at: 2026-12-25T15:44:09.406Z
updated_at: 2026-12-25T15:44:09.406Z
---
Suspected from reading, not shown by a run. A waiter renames a stage that was not refreshed for 300 s to clean-X. On SMB and Windows a rename acts on the opened directory and not on its path. If the stage's owner was only suspended and publishes in the same instant, the prune could move the directory after it has become <lock>, and a second process could acquire. The SMB study tests this. The new design must exclude it.
