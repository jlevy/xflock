---
type: is
id: is-01maq275fpdwd7243ddwhf3k9h
title: Linux SMB client can hang for good when one process lists a lock directory and another renames onto it
kind: bug
status: in_progress
priority: 1
version: 3
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01mapyafe9ccwjexf9atg1pbqm
hold: null
hold_until: null
created_at: 2026-12-25T16:58:17.462Z
updated_at: 2026-12-25T18:28:16.171Z
started_at: 2026-12-25T18:28:16.171Z
---
Seen once in about 15 runs of heavy contention (Linux 7.0 cifs client, Samba 4.23.6 with directory leases, both processes on one mount), with the kernel's hung-task report: getdents holds the lock of <lock> and waits for the lock of the parent directory (open_cached_dir, path_to_dentry), rename onto <lock> holds the parent and waits for <lock>. Neither process can be killed, and work in that directory stops until a reboot. A kernel bug, not xflock's: any program that lists a directory while another replaces it can meet it. Today xflock lists <lock> at every poll and every release. Change: the ordinary cycle lists nothing; a waiter lists only a directory that stayed the same for the whole wait, at most once per holder. The mount option nohandlecache avoids the bug; document it. A report to the kernel developers is drafted; the owner decides whether it is sent. Blocks v0.1.

## Notes

CI job 160221968877 (PR #16 at 323bf50, code that still lists <lock> at each contention) stopped responding in sigkill-stress for 29 minutes, right after a 5.8 s listdir of <lock>; probably this hang, no kernel report in the log. V5 (no listing in the normal cycle; a waiter lists once after 1 s): Python version measured in QEMU with Samba 4.23.6: 629-805 acquires in 40 s against 34-142, no call over 1 s, 12960 acquires in 10 min, no hang; but these runs never listed, so the rate for the remaining listing is being measured. Port to all three languages in work for PR #16.
