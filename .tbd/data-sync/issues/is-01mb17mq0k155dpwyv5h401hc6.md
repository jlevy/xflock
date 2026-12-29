---
type: is
id: is-01mb17mq0k155dpwyv5h401hc6
title: "A1: Windows SMB script deletes an existing share and directory of the same name"
kind: bug
status: open
priority: 2
version: 1
labels:
  - review-a
  - pr-41
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T15:45:28.595Z
updated_at: 2026-12-29T15:45:28.595Z
---
Review A on PR #43 (stack 42, head c2d00410a), checked against the code. Read, not run. smb_windows.ps1 calls Smb-Down before it creates anything, so it removes a share named xflocktest and C:\xflock-smb-share even if it did not make them; the handle filter also matches C:\xflock-smb-share2; a failure inside Smb-Up skips the cleanup. Smallest fix: Smb-Up refuses if the share or directory exists and names the explicit `down` step; move Smb-Up inside the try only for what it created; match the path with a trailing backslash. Per-run names are not needed.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
