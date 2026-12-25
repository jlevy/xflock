---
type: is
id: is-01mapy5vy4tv2y4kv81at3fh1v
title: Find out whether any FUSE file system is reliable enough for locks
kind: task
status: closed
priority: 2
version: 3
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
created_at: 2026-12-25T15:47:40.612Z
updated_at: 2026-12-25T15:56:30.967Z
closed_at: 2026-12-25T15:56:30.967Z
close_reason: "Studied from the sources. Not supported: Docker Desktop folder sharing and other closed host sides, gRPC FUSE, WSL2 shares, sshfs, gcsfuse, s3fs, rclone mount, and all rare or unstudied kinds. Planned, not in v0.1: virtiofs served by virtiofsd in its default cache mode, which reads as reliable but has not been run."
resolution: null
duplicate_of: null
---
The owner first ruled FUSE out, then asked to explore whether other forms than gcsfuse, s3fs, rclone and sshfs are acceptable: virtiofs, Docker Desktop shares, bindfs, mergerfs, gocryptfs, ntfs-3g, fuse-overlayfs, GlusterFS, CephFS, JuiceFS. It decides only which mounts xflock claims, and must not make the design more complex. Until then no FUSE mount is supported.

## Notes

The owner: unreliable kinds of FUSE such as sshfs and gcsfuse are excluded, "because we know they're unreliable and we don't want to support them, period." That is final for sshfs, gcsfuse, s3fs and rclone mount. Another kind is supported only if it is shown to be reliable as people normally mount it; no special options and no code for it.
