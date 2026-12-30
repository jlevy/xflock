---
type: is
id: is-01mb2s6r1ba2qy8fvm06keef0c
title: "Reference: say clean_xflock on Linux SMB is offline-only"
kind: task
status: closed
priority: 4
version: 3
delegate: antigravity-d1e04d4b@spud10.local
labels: []
dependencies: []
hold: null
hold_until: null
review: null
created_at: 2026-12-30T06:11:39.691Z
updated_at: 2026-12-30T15:13:35.214Z
started_at: 2026-12-30T15:04:27.494Z
closed_at: 2026-12-30T15:13:35.214Z
close_reason: "Clarified offline-only clean_xflock() on Linux SMB in docs/xflock-reference.md and added live offline clean_xflock / driver clean invariant verification to devtools/verify_network_fs.py (PR #45, d6953ec, 32/32 CI green including Linux SMB 3.0, Windows SMB 3.1.1, NFSv4.2/4.1/3, and local disks)."
resolution: null
duplicate_of: null
---
f71190d94 (#43), docs/xflock-reference.md:324-329: the Linux SMB bullet lists clean_xflock() as preserved right beside lock/release, without the condition the spec (XF-LAY-02, XF-INS-05) and the docstring state: it lists <lock>/, so run it only after every contender has stopped. Add 'offline'. Also, devtools tests clean_xflock on Windows SMB (smb_windows.ps1:279,417) but not on a Linux SMB mount; one assertion after the stress run would cover the claim.
