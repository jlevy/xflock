---
type: is
id: is-01maq275fpdwd7243ddwhf3k9h
title: Linux SMB client can hang for good when one process lists a lock directory and another renames onto it
kind: bug
status: in_progress
priority: 1
version: 6
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01mapyafe9ccwjexf9atg1pbqm
child_order_hints:
  - is-01maq7y67t5c2az5240jfz7564
hold: null
hold_until: null
created_at: 2026-12-25T16:58:17.462Z
updated_at: 2026-12-25T18:42:05.819Z
started_at: 2026-12-25T18:28:16.171Z
---
Seen once in about 15 runs of heavy contention (Linux 7.0 cifs client, Samba 4.23.6 with directory leases, both processes on one mount), with the kernel's hung-task report: getdents holds the lock of <lock> and waits for the lock of the parent directory (open_cached_dir, path_to_dentry), rename onto <lock> holds the parent and waits for <lock>. Neither process can be killed, and work in that directory stops until a reboot. A kernel bug, not xflock's: any program that lists a directory while another replaces it can meet it. Today xflock lists <lock> at every poll and every release. Change: the ordinary cycle lists nothing; a waiter lists only a directory that stayed the same for the whole wait, at most once per holder. The mount option nohandlecache avoids the bug; document it. A report to the kernel developers is drafted; the owner decides whether it is sent. Blocks v0.1.

## Notes

State on 2026-12-25, 18:40 UTC. The change is measured in Python (xf-j8ux: rules, results, patch) and is being ported to all three languages for PR #16.
CI job 160221968877 (PR #16 at 323bf50, code that lists <lock> at each contention) stopped responding in sigkill-stress for 29 minutes. Its log shows calls of up to 8 s and then two processes in state D, in vfs_rmdir and filename_create. It fits this hang; the listing process is not in the log, so it is not proven.
Open: how often the one remaining listing of a waiter (after 1 s, once per holder) can still hang. It is being measured. If it does, make the look rarer or drop it on Linux SMB.
The report to the kernel developers is not written yet. The owner decides whether it is sent.
Second CI case: job 160198272950 (PR #15 at a7d5736) also ran into its 30-minute limit, with processes in state D in its log.
