---
type: is
id: is-01maw59zcbew7ghbdzzszqqq8h
title: Refresh main README and v0.1 documentation for first release
kind: task
status: closed
priority: 1
version: 3
delegate: antigravity-0f4aca5e@spud10.local
labels: []
dependencies: []
hold: null
hold_until: null
review: null
created_at: 2026-12-27T16:28:27.402Z
updated_at: 2026-12-27T16:53:11.182Z
started_at: 2026-12-27T16:29:21.565Z
closed_at: 2026-12-27T16:53:11.182Z
close_reason: "Delivered in PR #18 (head 25eee38, 28/28 CI checks passing): refreshed README.md, unified Supported/Planned/Unsupported filesystems in docs/xflock-reference.md, resolved cross-doc drift and Common Doc Guidelines findings, moved completed plan spec to docs/project/specs/done/, and reconciled 35 completed beads."
resolution: null
duplicate_of: null
---
Update README.md, docs/xflock-reference.md, docs/xflock-notes.md, docs/network-fs-qa.md, docs/publishing.md, CHANGELOG.md, and package READMEs for v0.1.0 readiness: highlight xflock significance as a consistent, rigorously verified flock-free local and cross-platform locking implementation; pull FUSE out of the 3-point core pitch into a concise side note; add a unified Supported / Planned / Unsupported filesystem table at one consistent level (including FUSE, closed host-folder shares, 9p, NFS soft/softerr/async, and object-store gateways) while preserving legacy debugging research where useful; fix factual drift (TypeScript async row, verify-network-fs.yml 3-language and two-client CI description, virtiofsd vs Docker Desktop wording, internal bead IDs in docs/publishing.md); and clean up common-doc-guidelines formatting and prose issues.
