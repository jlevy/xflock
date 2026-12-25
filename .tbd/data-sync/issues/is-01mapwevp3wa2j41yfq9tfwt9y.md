---
type: is
id: is-01mapwevp3wa2j41yfq9tfwt9y
title: Understand SMB, NFS and Windows file systems from the ground up, and choose the simplest design
kind: task
status: open
priority: 1
version: 12
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
child_order_hints:
  - is-01mapxzdnzb0m07pc8ep2nssta
  - is-01mapy5vy4tv2y4kv81at3fh1v
  - is-01mapyafe9ccwjexf9atg1pbqm
  - is-01maq7xpb4c0d1vgdjsp1mp3kt
  - is-01maq7y4xkgpm2mv28gkfhj3gd
  - is-01maq7y57vcgwwme1ge9p45wvf
  - is-01maq7y5jbms7npd45x67ek4ty
  - is-01maq7y5xcg55h8emg1mr5sms8
created_at: 2026-12-25T15:17:38.114Z
updated_at: 2026-12-25T18:38:18.080Z
---
The owner: understand why there were so many Samba bugs, whether xflock uses Samba in a way that causes them, and whether a better model is simpler or more robust; the same for every other file system that has caused bugs. Two senior studies: SMB and Windows (same rules for deleting and sharing), and NFS with 9p, FUSE and container volumes. Then one design for all of them. No new SMB or NFS rule goes into the lock before that. Related: xf-ntc6.

## Notes

Result: the protocol stays for v0.1. Decisions: xf-1ton. The studies in full: xf-ais8 (SMB and Windows), xf-6q8g and xf-2sqp (false ENOENT and stalls), xf-m7kl (NFS and 9p), xf-4jaf (FUSE and virtiofs). Work that follows: xf-4n3p and xf-ntc6.
The owner's rule for support: only commonly used file systems that are reliable enough for high levels of concurrent use; everything else is explicitly not supported (docs/development.md).
