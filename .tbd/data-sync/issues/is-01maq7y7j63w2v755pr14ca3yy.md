---
type: is
id: is-01maq7y7j63w2v755pr14ca3yy
title: "After v0.1: file systems to test before they are supported"
kind: task
status: open
priority: 3
version: 3
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T18:38:16.134Z
updated_at: 2026-12-30T15:02:52.628Z
---
Decided in xf-1ton. None of these has run.
- virtiofs served by virtiofsd in its default cache mode: a host and two guests on one share, with the overlap and kill tests. Then the refusal of the FUSE type on Linux (XF-NAM-05) must let it through; a guest cannot tell virtiofsd from a closed host side, so the documentation has to exclude those.
- NFS 4.0, NFS servers other than Linux (EFS, ONTAP, Ganesha), and macOS as NFS client.
- Windows file servers and macOS as SMB client.
Not planned: other FUSE file systems, folder sharing of Docker Desktop and similar tools, 9p, NFS with `soft` or an `async` export.

## Notes

Updated 2026-12-30 after v0.3.0 (PR #41, 05b7240):
- Windows SMB 3.1.1: DONE — live-verified in CI (Windows Server 2025 dual loopback UNC endpoints across Python, Rust, and TypeScript; supported).
- macOS SMB (smbfs): DONE — live-tested on macOS 26.7.3 against Samba 4.25.3; explicitly marked unsupported due to permanent uninterruptible U-state kernel deadlocks under contention.
- Still open: virtiofs (virtiofsd default cache mode, multi-guest), NFSv4.0 / non-Linux NFS servers (AWS EFS, GCP Filestore, NetApp ONTAP, NFS-Ganesha) / macOS NFS client, and multi-host LAN/cloud SMB servers (e.g. Azure Files).
