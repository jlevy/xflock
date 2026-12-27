---
type: is
id: is-01maq7y5xcg55h8emg1mr5sms8
title: "Study: FUSE and virtiofs"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
review: null
created_at: 2026-12-25T18:38:14.444Z
updated_at: 2026-12-27T16:39:27.491Z
closed_at: 2026-12-27T16:39:27.491Z
close_reason: "Completed on 2026-12-25; v0.1 filesystem-scope decisions landed in PR #16 (ec37fc0), PR #17 (0e3fe92), and the v0.1 release docs refresh (xf-v60c). Post-v0.1 follow-ups remain tracked under xf-kw0u (xf-qk1x, xf-xdi3, xf-vhii)."
resolution: null
duplicate_of: null
---
Record of a study, kept here because its files lived only in a temporary work folder (`<scratch>`). It is evidence, not a rule: the specification, the code and xf-1ton decide where they differ.

# FUSE and virtiofs: planned or not supported?

Study for xflock, 2026-12-25. Read: Linux 7.0 `fs/fuse` (with `virtio_fs.c`) and
virtiofsd 1.15.0. Run: one detection test on a FUSE mount in this container (kernel 6.18).
Not run: any lock test on virtiofs (no KVM and no virtiofsd binary here).
Marks: [source], [run], [memory] = recalled, not checked.

## Answer

| Kind | List | Why |
| --- | --- | --- |
| Any FUSE or virtiofs mount, in v0.1 | not supported; refused where recognized | Owner's decision; nothing below blocks it |
| virtiofs served by **virtiofsd**, default cache mode (QEMU, libvirt, Kata, Proxmox on Linux hosts) | **planned** | Common, open, and the source shows what a lock needs; only a run on real VMs is missing |
| **Docker Desktop** folder sharing, and others with a closed host side (Apple's virtiofs under Docker Desktop, Lima and Colima `vz`, Podman on macOS, OrbStack; gRPC FUSE; WSL2) | **not supported** | The behaviour is set by a program nobody outside can read, and it cannot be run here |
| sshfs, gcsfuse, s3fs, `rclone mount` | not supported | Closed earlier |
| bindfs, mergerfs, gocryptfs, encfs, ntfs-3g | not supported | Not where shared work happens; not studied |
| fuse-overlayfs, GlusterFS and CephFS FUSE clients, JuiceFS | not supported | Not studied, so not shown reliable |

Rule for users: the lock's parent directory is on a local disk, NFS or SMB. It is not on
a FUSE mount, and not in a folder that a host shares into a virtual machine or container.
Inside a container, use its own disk or a named volume.

## The finding that decides it

The Linux FUSE client has no policy of its own; the program on the other side chooses, in
each reply [source, `fs/fuse/dir.c`]:

- How long a name is trusted: `fuse_change_entry_timeout()` (298-302) stores the lifetime
  the reply gives. Until then `fuse_dentry_revalidate()` (384-470) answers `lstat`, `open`
  and path walks from memory, without asking.
- Whether "does not exist" is remembered: only if the program answers so (603-655).
- Whether a listing is kept: only if it sets `FOPEN_CACHE_DIR` (`readdir.c` 597).
- What a change does: `mkdir`, `rename`, `unlink`, `rmdir` are always sent (1108-1322),
  and a create or a rename target is always looked up again first (401, `namei.c` 3850).
  So the change is as atomic as the program makes it.

virtiofsd 1.15.0 makes all four choices well [source]: one host system call per change
(`renameat2`, `passthrough/mod.rs` 2129-2140; `unlinkat`, 1092); names and attributes
trusted for 1 s (`main.rs` 726-731); "does not exist" never remembered (lookup returns the
error, 907-909, `server.rs` 235); no kept listings in the default mode (1020-1041). Two
sides of one directory (host and guest, or two guests) can therefore differ for at most
1 s, and every change is decided by the host kernel. By this reading, that delays a waiter
and cannot give two holders; no run has confirmed it yet.

For Docker Desktop and the like the same four choices exist, in closed code. "virtiofs"
names the transport, not the behaviour.

## What "planned" still needs

- A run: host and two guests on one share, default mode, the existing overlap and kill
  tests.
- The claim limited to the default mode. `--cache=always` and `metadata` trust names for
  86,400 s and keep listings (`main.rs` 728-730); they are meant for a guest that has the
  directory to itself.
- One sentence on a stopped host daemon: guest processes then wait and cannot be killed
  (`virtio_fs.c` 1260-1269, `dev.c` 581-585), as on a hard NFS mount.
- A decision on the check below: a guest sees the same type for virtiofsd and for a
  closed host side, so once virtiofs is admitted, only the documentation excludes those.

## Can v0.1 recognize these mounts?

| System | Check | Catches | Misses |
| --- | --- | --- | --- |
| Linux | `statfs` type `0x65735546` | `fuse`, `fuse.<name>`, `fuseblk`, `virtiofs`: one superblock code path (`inode.c` 645, 1704) [source]. bindfs here: `0x65735546`, type `fuse` [run] | A layer on top: overlayfs over a FUSE mount reports `0x794c7630`, `overlay` [run]. Docker Desktop may show its own type, `fakeowner` [memory] |
| macOS | `statfs` type name `macfuse`, `osxfuse`, `virtiofs` [memory] | macFUSE mounts; a macOS guest's shares | FUSE-T: it serves the file system through a local NFS or SMB server (its README), so it looks like a network mount |
| Windows | none that holds | Defaults only: WinFsp `FUSE` and `FUSE-<name>`, virtio-win `VirtIO-FS` | The program picks the name: WinFsp `ExactFileSystemName` (`fuse.c` 709, 895); the Dokan sample reports `NTFS` (`mirror_operations.c` 1792). Node cannot read it |

Recommendation: on Linux, refuse on that one value, with an error that names the mount
type. All three implementations already read it for SMB (policy matrix, row 9), so it
costs one comparison. On macOS, add the three names if wanted. On Windows, documentation
only. Present the check as a help, not as a guarantee.

## For the coordinator

- The reference contradicts itself: lines 24-25 exclude virtiofs, lines 36, 118 and 325
  list "VM/container volumes" as supported. Suggested wording: disks and named volumes
  inside a VM or container, not folders shared from its host.
- Refusing FUSE will raise errors in Docker Desktop containers whose project folder comes
  from macOS, if the mount shows as FUSE or virtiofs there. That is the most common place
  where a developer tool meets virtiofs.
- Coverage before this study: gcsfuse and sshfs from source; bindfs and sshfs one manual
  run each (notes 245-251); virtiofs one sentence. The code refuses no FUSE mount today;
  it only withholds reclaim after a reboot (spec 401).
- Left behind: Ubuntu packages `bindfs` and `fuse` installed in this container. The
  bindfs process (pid 24897) and both test mounts are gone.
