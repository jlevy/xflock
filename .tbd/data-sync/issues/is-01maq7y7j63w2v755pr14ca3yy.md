---
type: is
id: is-01maq7y7j63w2v755pr14ca3yy
title: "After v0.1: file systems to test before they are supported"
kind: task
status: open
priority: 3
version: 1
labels: []
dependencies: []
parent_id: is-01mapyafe9ccwjexf9atg1pbqm
created_at: 2026-12-25T18:38:16.134Z
updated_at: 2026-12-25T18:38:16.134Z
---
Decided in xf-1ton. None of these has run.
- virtiofs served by virtiofsd in its default cache mode: a host and two guests on one share, with the overlap and kill tests. Then the refusal of the FUSE type on Linux (XF-NAM-05) must let it through; a guest cannot tell virtiofsd from a closed host side, so the documentation has to exclude those.
- NFS 4.0, NFS servers other than Linux (EFS, ONTAP, Ganesha), and macOS as NFS client.
- Windows file servers and macOS as SMB client.
Not planned: other FUSE file systems, folder sharing of Docker Desktop and similar tools, 9p, NFS with `soft` or an `async` export.
