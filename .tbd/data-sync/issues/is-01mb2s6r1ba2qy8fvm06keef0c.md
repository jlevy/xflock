---
type: is
id: is-01mb2s6r1ba2qy8fvm06keef0c
title: "Reference: say clean_xflock on Linux SMB is offline-only"
kind: task
status: open
priority: 4
version: 1
labels: []
dependencies: []
created_at: 2026-12-30T06:11:39.691Z
updated_at: 2026-12-30T06:11:39.691Z
---
f71190d94 (#43), docs/xflock-reference.md:324-329: the Linux SMB bullet lists clean_xflock() as preserved right beside lock/release, without the condition the spec (XF-LAY-02, XF-INS-05) and the docstring state: it lists <lock>/, so run it only after every contender has stopped. Add 'offline'. Also, devtools tests clean_xflock on Windows SMB (smb_windows.ps1:279,417) but not on a Linux SMB mount; one assertion after the stress run would cover the claim.
