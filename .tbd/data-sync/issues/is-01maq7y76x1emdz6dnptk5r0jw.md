---
type: is
id: is-01maq7y76x1emdz6dnptk5r0jw
title: "NFS: find the cause of one 8 s timeout seen without the timestamp refresh"
kind: bug
status: open
priority: 3
version: 1
labels: []
dependencies: []
parent_id: is-01mapyafe9ccwjexf9atg1pbqm
created_at: 2026-12-25T18:38:15.773Z
updated_at: 2026-12-25T18:38:15.773Z
---
Not a blocker for v0.1: the timestamp refresh stays, and with it no such failure is known. It is the reason why the refresh was not removed.

CI job 160198272837 (PR #15), NFSv4.2, two clients, sidecar kept, timestamp refresh patched out: stale-cache search, seed 909457:
FAIL fuzz-e3c9f99c after A:cycle A:live B:die-acquiring A:look A:look B:die A:die
LockTimeoutError: could not acquire lock .../x within 8s (contended by another process)
The same configuration passed the overlap, invariant and kill tests (0 overlaps); NFSv3 and 4.1 passed all lines.
Question: is it a cached view of `<lock>` that is not refreshed for more than 8 s (directory delegations of Linux 7.0, see the NFS study), and can it also happen, more rarely, with the refresh? If the cause is a view that only costs time, say so in the reference.
