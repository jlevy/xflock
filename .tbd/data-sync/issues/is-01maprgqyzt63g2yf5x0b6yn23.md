---
type: is
id: is-01maprgqyzt63g2yf5x0b6yn23
title: Drop the explanations for cross-user permission problems
kind: task
status: open
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
created_at: 2026-12-25T14:08:45.535Z
updated_at: 2026-12-25T15:12:12.174Z
---
R6. The permission rules and shared-group use stay. The user sees the system's error or a timeout with the holder, the last error and the release command. Waits for the owner. Report: https://github.com/jlevy/xflock/pull/15#issuecomment-8068314083

## Notes

Tentative decision by the coordinating agent under the decisions grant, not yet confirmed by the owner: do it, as a separate commit in the PR on top of #15, so that it is easy to drop. Keep one fixed sentence on how to share a lock between users.
