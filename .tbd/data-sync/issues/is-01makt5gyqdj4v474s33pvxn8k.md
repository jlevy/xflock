---
type: is
id: is-01makt5gyqdj4v474s33pvxn8k
title: "xflock in Python, TypeScript and Rust: PR stack #8 to #16 (START HERE for current status)"
kind: epic
status: closed
priority: 1
version: 43
spec_path: docs/project/specs/done/plan-2026-12-24-cross-language-conformance-and-ports.md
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
  - is-01mar5zmzhgyqrny62b37t7xwn
review: null
created_at: 2026-12-24T10:39:51.767Z
updated_at: 2026-12-27T16:39:32.072Z
closed_at: 2026-12-27T16:39:32.072Z
close_reason: "PR stack #8–#17 merged to main (xf-jg9u) and governing plan moved to docs/project/specs/done/. Remaining v0.1.0 launch tasks live in xf-gk07, xf-elsm, and xf-01ll; post-v0.1.0 backlog lives under xf-kw0u."
resolution: null
duplicate_of: null
---

## Notes

START HERE. State on 2026-12-25, 18:38 UTC. The PR descriptions carry the same status.

THE WORK. GitHub stack 10, merged in this order: #8 specification and Python, #9 conformance suite, #11 TypeScript, #12 Rust, #13 fuzzer, release workflow and docs, #15 review follow-ups and engineering principles, #16 simplifications and file systems of v0.1. #14 is separate and small: install lines in python/README.md on main.

STATE. #8 to #13: reviewed, every finding answered on its PR, CI green, unchanged since. They wait for the end of the stack, because #16 fixes problems that they contain. #15 and #16: drafts, not reviewed yet. #16 is green at b39ff0a. On #15 the job "NFS evidence" is red on purpose: it is a measurement (see xf-vyob).

GOAL. The owner wants a stable v0.1 as soon as possible. Principles for scope and simplicity: docs/development.md, "Stability Without Overengineering" (on #15). By them the coordinating agent decides single cases; merging, tags and releases need the owner's own message.

NEXT, IN ORDER
1. xf-4n3p and xf-ntc6: the SMB change for #16. Tested in Python (xf-j8ux), being ported to all three languages. Being measured: how often the one remaining listing can still hang the Linux client.
2. xf-cj93: two small requirement cuts, only if cheap with 1. xf-qci8: public API of the packages.
3. xf-vyob: remove the measuring jobs from #15, rebase #16.
4. xf-4csm: reviews of #15 and #16, answer them, take both out of draft.
5. xf-jg9u: merge. Only the owner's own message authorizes that.
6. xf-elsm: rehearse release.yml on main. It has never run.
7. xf-gk07: the owner's settings, before the first v* tag.

WAITING FOR THE OWNER: who reviews #15 and #16 while Fable is not available (xf-4csm); merging (#14 at any time, then the stack); the settings in xf-gk07.

WHERE TO LOOK. File systems of v0.1 and why: xf-1ton. Studies of SMB, NFS and FUSE in full: under xf-vkkn. All simplifications: xf-i1hf. Design decisions behind the review fixes: xf-fffb. Deferred work, none of it blocking: xf-kw0u. After v0.1: xf-xdi3. How to build and test: docs/development.md.

WORKING ON THE STACK. #8 to #13 are reviewed: put new fixes into #16 (or #15 if they belong there), so that the reviewed heads do not move. After a change to a lower branch, rebase the ones above with plain git and push all of them in one atomic push with --force-with-lease. GitHub tests each PR merged with the newest state of the ones below. Run the Python tests also as an ordinary user: as root, permission tests are skipped or pass wrongly.

NOT PROVEN BY ANY RUN: release.yml; the multi-host network job; the rollback of a publish that ran but reported a refusal, on a real network mount (tested with injected errors); the SMB change in Rust and TypeScript.
