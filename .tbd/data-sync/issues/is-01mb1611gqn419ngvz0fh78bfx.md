---
type: is
id: is-01mb1611gqn419ngvz0fh78bfx
title: Address reviews S and A of stack 42 (f02 container format, v0.3.0)
kind: epic
status: closed
priority: 1
version: 30
delegate: antigravity-d1e04d4b@spud10.local
labels:
  - review-s
dependencies: []
child_order_hints:
  - is-01mb1611vvcwgtyr9v0jkvhxgz
  - is-01mb16127htsj62ek89cpg1r77
  - is-01mb1612jw77rk0vs9hdqyx19g
  - is-01mb1612zrwmee5r9e4zghdss8
  - is-01mb1613dq1v4qbdn0ktysbbkp
  - is-01mb1613sj45hfyfwvhecktq6m
  - is-01mb16145d7ssrszfxc2e8afcq
  - is-01mb1614fg4emk7480f4bz2kd6
  - is-01mb1614x38hez8r712c1qx51h
  - is-01mb1615828a9frf33qnsmhts6
  - is-01mb1615p1qy4sfwtssmg7v26h
  - is-01mb16160pmsvmwj4gh444484y
  - is-01mb1616f2mx4hqg2366hqf7zq
  - is-01mb1616w3grg4zqwk5z4gqfvd
  - is-01mb17mq0k155dpwyv5h401hc6
  - is-01mb17mqbs1yq7dx199wa5kbdw
  - is-01mb17mqqcsmdx1cztkgardmgv
  - is-01mb17mr2eqa54nrt6x1qgg5yq
  - is-01mb17mrd7dq0z9skgzxnz09jj
  - is-01mb1d40ncv9ryfct2dytn95yn
  - is-01mb1d4155a307cxxdh9a2p87n
  - is-01mb1d41mtc49k4wwjpet2rwpk
  - is-01mb1d424zwyc0tgck6gr2bar7
  - is-01mb1d42mry8q4xnfc1x4ht6dz
  - is-01mb1hxwvyb8ad3psv307bsztr
  - is-01mb1j05mk8hdbx1xhwesxc3wm
hold: null
hold_until: null
review: null
created_at: 2026-12-29T15:17:15.412Z
updated_at: 2026-12-29T19:28:39.002Z
started_at: 2026-12-29T17:21:12.718Z
closed_at: 2026-12-29T19:28:36.851Z
close_reason: "All 25 findings across Senior Reviews S and A dispositioned (23 fixed, 2 declined: A6/A8), verified 100% green CI + multi-host VM run 52593985963 (5/5 green), PR descriptions and Metabrowser guides refreshed (all ready), and marked disposition comments posted on PR #43 (#issuecomment-8197279612, #issuecomment-8197280496)."
resolution: null
duplicate_of: null
---
Review S on PR #43 (stack 42, head c2d00410a). One child per finding. NFS kill test (S4) is tracked in xf-io4t.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.

## Notes

Not planned, from Review A: A6 (a separate supervisor process for the overlap test; the CI job limit of 30 minutes already bounds it) and A10 (refuse a marker file that is not empty).
