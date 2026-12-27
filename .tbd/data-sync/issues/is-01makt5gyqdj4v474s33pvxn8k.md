---
type: is
id: is-01makt5gyqdj4v474s33pvxn8k
title: "xflock in Python, TypeScript and Rust: PR stack #8 to #16 (START HERE for current status)"
kind: epic
status: closed
priority: 1
version: 44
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
updated_at: 2026-12-27T16:53:12.860Z
closed_at: 2026-12-27T16:39:32.072Z
close_reason: "PR stack #8–#17 merged to main (xf-jg9u) and governing plan moved to docs/project/specs/done/. Remaining v0.1.0 launch tasks live in xf-gk07, xf-elsm, and xf-01ll; post-v0.1.0 backlog lives under xf-kw0u."
resolution: null
duplicate_of: null
---

## Notes

START HERE. State on 2026-12-26.

DONE. Everything is merged into main: #8 to #17 (Python, TypeScript, Rust, the conformance suite, release workflow, simplifications, file systems of v0.1, format f01) and #14 (install lines). CI is green at 0e3fe92, the commit with the whole stack. No PR is open.

NEXT, BEFORE THE FIRST RELEASE (v0.1.0)
1. xf-elsm: rehearse release.yml on main (manual run with publish=false; it publishes nothing). It has never run. It includes the multi-host network job, which has never run on GitHub either. Needs the owner's OK to start it.
2. xf-gk07: settings that only the owner can make: the `release` environment and the publishers on PyPI, crates.io and npm. Steps: docs/publishing.md. Before any v* tag.
3. xf-01ll: restore the normal install lines in the three READMEs, in the release commit.
4. The tag v0.1.0. Only the owner's own message authorizes it.
Cheap only before the release, not blocking: the rest of xf-cj93 (LIV-02 margin).

PRINCIPLES. docs/development.md, "Stability Without Overengineering". Single cases of scope and simplicity are decided by the coordinating agent; merging, tags and releases need the owner's own message.

WHERE TO LOOK. File systems of v0.1 and why: xf-1ton. Studies of SMB, NFS and FUSE: under xf-vkkn. Simplifications: xf-i1hf. Design decisions behind the review fixes: xf-fffb. Deferred work, none of it blocking: xf-kw0u. After v0.1: xf-xdi3, xf-vhii.
