---
type: is
id: is-01mapwevp3wa2j41yfq9tfwt9y
title: Understand SMB, NFS and Windows file systems from the ground up, and choose the simplest design
kind: task
status: open
priority: 1
version: 4
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
child_order_hints:
  - is-01mapxzdnzb0m07pc8ep2nssta
  - is-01mapy5vy4tv2y4kv81at3fh1v
created_at: 2026-12-25T15:17:38.114Z
updated_at: 2026-12-25T15:47:40.612Z
---
The owner: understand why there were so many Samba bugs, whether xflock uses Samba in a way that causes them, and whether a better model is simpler or more robust; the same for every other file system that has caused bugs. Two senior studies: SMB and Windows (same rules for deleting and sharing), and NFS with 9p, FUSE and container volumes. Then one design for all of them. No new SMB or NFS rule goes into the lock before that. Related: xf-ntc6.

## Notes

Scope: SMB, Windows, NFS, and 9p as far as xflock claims it. FUSE of any kind, virtiofs included, is out: the owner ruled it out as almost always unreliable for locks. Code, vectors and tests that exist only for FUSE are candidates for removal.
