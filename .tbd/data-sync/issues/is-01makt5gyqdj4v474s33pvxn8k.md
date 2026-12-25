---
type: is
id: is-01makt5gyqdj4v474s33pvxn8k
title: "xflock in Python, TypeScript and Rust: PR stack #8 to #15 (START HERE for current status)"
kind: epic
status: open
priority: 1
version: 39
labels: []
dependencies: []
child_order_hints:
  - is-01makt5h7df8tmn4g8ep55hpvs
  - is-01makt5hg9yrj2shvdvrmgzpfm
  - is-01makt5hrwn885bay64h7mheqp
  - is-01makt5j1s5vfck603t9n07n8m
  - is-01makt5jaqtmk4hn8jvcfxb1tb
  - is-01makv8gk64mrqyewbrt5drvb7
  - is-01makz1qmp7mk09v0h67hg53a3
  - is-01makz1r491tr9bwzh7z2hkjrb
  - is-01mam4g3fkxkgdde3rfna720bn
  - is-01mam4g3tjpcxpexecea1qr5kc
  - is-01mamma5jb8es6819ckjad4fxf
  - is-01mamma5vhcr982wx9snj3fjr7
  - is-01maphkk2e0xhw7sz2mxc7n3xj
  - is-01maphkrncb2318m0q43jh5qbj
  - is-01maphkrykkeqkq1dp9fdma3x5
  - is-01maphks7kg6hda4ad48p0x2pc
  - is-01maphksh60g1cmqskwecqgvga
  - is-01maphksv3kezm4majwhfax965
  - is-01maphkt4bhbg3p8sn2cqqhca8
  - is-01mapqeh723phmfzd0dhw68d8j
  - is-01maprgphbcj61kn5afw35snr2
  - is-01maq7y7wnqx8k01y0svnh3w51
created_at: 2026-12-24T10:39:51.767Z
updated_at: 2026-12-25T18:38:16.469Z
---

## Notes

START HERE. State on 2026-12-25, 15:48 UTC. The PR descriptions carry the same status.

The work: GitHub stack 10, merged in this order: #8 specification and Python, #9 conformance suite, #11 TypeScript, #12 Rust, #13 fuzzer, release workflow and docs. #15 (draft) sits on top of #13 and answers Review D. #14 is separate and small: install lines in python/README.md on main.

Reviews: every finding of Reviews A, B and C has a disposition in a marked reply on its PR ("Dispositions for review X"). Review D covers the commits after Review C: xf-1yb8, answered under xf-e8e4. Its findings are all Low, are fixed in #15 and have dispositions on each PR, so that the reviewed heads do not move.

Next, in order:
1. xf-e8e4: finish #15, which also takes the beads in progress under xf-kw0u.
2. xf-vkkn: two studies (SMB and Windows; NFS and 9p) look for one design that avoids the file system bugs, from the sources. The cause of the SMB errors (xf-ntc6) is known: directory leases of Samba 4.22 and later. No new workaround before they report, and wait with the merge of #8 to #13 until then. xf-i1hf: simplifications for a PR on top of #15; the owner decided the record format (xf-4phk).
3. xf-jg9u: merge. Only the owner's own message authorizes that.
4. xf-elsm: rehearse release.yml on main. It has never run.
5. xf-gk07: owner's settings, before the first v* tag.

Waiting for the owner: only merging (#14, then the stack), and the settings in xf-gk07. The owner leaves single decisions on scope and simplification to the coordinating agent, by the principles in docs/development.md.

Where to look: why things are the way they are: xf-fffb. Deferred work, none of it blocking: xf-kw0u. How to build and test: docs/development.md.

Working on the stack: fix a problem on the lowest PR that owns the code, rebase the PRs above it with plain git, and push all changed branches in one atomic push with --force-with-lease. GitHub tests each PR merged with the newest state of the ones below, so a partial push gives confusing failures.

Not proven by any run: release.yml; the multi-host network job; the rollback of a publish that ran but reported a refusal, on a real network mount (it was tested with injected errors).
