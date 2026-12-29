---
type: is
id: is-01maz0nynj2dthfej6bsy948w1
title: Release on NFSv4 can fail with EREMOTEIO after another process was killed
kind: bug
status: closed
priority: 2
version: 3
spec_path: docs/project/specs/active/plan-2026-12-28-v03-f02-container-format.md
labels: []
dependencies: []
review: null
created_at: 2026-12-28T19:05:20.305Z
updated_at: 2026-12-29T02:19:32.707Z
closed_at: 2026-12-29T02:19:32.707Z
close_reason: "Implemented f02 container format, Issue #36 ergonomics, and backlog bugfixes across Python, Rust, and TypeScript with 100% passing unit, fault, coverage, and 3-way packaged conformance/interop suites."
resolution: null
duplicate_of: null
---
Seen once in the NFS kill stress of PR 34 (run 52360561228, job 161951315776): the retire rename waited 15.2 s and then failed with EREMOTEIO (errno 121). The Linux NFS client returns that when the reply is for a different request (fs/nfs/nfs4xdr.c, __decode_op_hdr), which can follow a killed process that left a request unfinished. _retire_lock looks for its receipt and then raises, so the caller gets an OSError and the lock stays held while its process lives. v0.2.0 has the same code path. Candidate fix: treat EREMOTEIO like the other transient errors of the release rename, in all three ports. Not layout-specific.
