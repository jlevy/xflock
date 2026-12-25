---
type: is
id: is-01maq275fpdwd7243ddwhf3k9h
title: Linux SMB client can hang for good when one process lists a lock directory and another renames onto it
kind: bug
status: in_progress
priority: 1
version: 8
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01mapyafe9ccwjexf9atg1pbqm
child_order_hints:
  - is-01maq7y67t5c2az5240jfz7564
hold: null
hold_until: null
created_at: 2026-12-25T16:58:17.462Z
updated_at: 2026-12-25T20:15:12.575Z
started_at: 2026-12-25T18:28:16.171Z
---
Seen once in about 15 runs of heavy contention (Linux 7.0 cifs client, Samba 4.23.6 with directory leases, both processes on one mount), with the kernel's hung-task report: getdents holds the lock of <lock> and waits for the lock of the parent directory (open_cached_dir, path_to_dentry), rename onto <lock> holds the parent and waits for <lock>. Neither process can be killed, and work in that directory stops until a reboot. A kernel bug, not xflock's: any program that lists a directory while another replaces it can meet it. Today xflock lists <lock> at every poll and every release. Change: the ordinary cycle lists nothing; a waiter lists only a directory that stayed the same for the whole wait, at most once per holder. The mount option nohandlecache avoids the bug; document it. A report to the kernel developers is drafted; the owner decides whether it is sent. Blocks v0.1.

## Notes

DECIDED 2026-12-25 20:15 UTC for v0.1: on a Linux SMB mount xflock never lists <lock> and never opens a record in it. Locking, waiting and releasing work as before. A dead holder is not taken over there; the timeout names no holder; an operator releases by token. In work for PR #16 (local branch work/r16-smb).
WHY: measured in QEMU (Linux 7.0, Samba 4.23.6), two mounts with 4 processes each, looks timed to meet releases: 5 deadlocks in 2225 listings with one look per holder; 2 more in about 180 with os.listdir(fd); 3 in 5536 with the old code. All 8 of the kernel stacks that were kept have one shape: getdents64 -> open_cached_dir -> lookup_slow holds <lock> and waits for the parent, while vfs_rename or vfs_rmdir on the same mount holds the parent and waits for <lock>. No deadlock with one mount (7146), with nohandlecache (5149), with Samba 4.19 (6103), or for scans of .locktmp (12657).
A SECOND PROBLEM, cause unknown: opening <lock>/owner-*.json while others contend stalled for 75 s and more, also with nohandlecache and with Samba 4.19 (3 runs each). So a mount option is not enough.
LATER, a way to bring takeover back: the holder keeps a copy of its record in .locktmp, which can be scanned safely; a waiter then needs only lstat in <lock>. Older versions would not be affected.
