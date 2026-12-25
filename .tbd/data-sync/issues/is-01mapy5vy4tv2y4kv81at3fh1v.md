---
type: is
id: is-01mapy5vy4tv2y4kv81at3fh1v
title: Find out whether any FUSE file system is reliable enough for locks
kind: task
status: open
priority: 2
version: 1
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
created_at: 2026-12-25T15:47:40.612Z
updated_at: 2026-12-25T15:47:40.612Z
---
The owner first ruled FUSE out, then asked to explore whether other forms than gcsfuse, s3fs, rclone and sshfs are acceptable: virtiofs, Docker Desktop shares, bindfs, mergerfs, gocryptfs, ntfs-3g, fuse-overlayfs, GlusterFS, CephFS, JuiceFS. It decides only which mounts xflock claims, and must not make the design more complex. Until then no FUSE mount is supported.
