---
type: is
id: is-01maq275fpdwd7243ddwhf3k9h
title: Linux SMB client can hang for good when one process lists a lock directory and another renames onto it
kind: bug
status: in_progress
priority: 1
version: 7
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01mapyafe9ccwjexf9atg1pbqm
child_order_hints:
  - is-01maq7y67t5c2az5240jfz7564
hold: null
hold_until: null
created_at: 2026-12-25T16:58:17.462Z
updated_at: 2026-12-25T19:36:34.289Z
started_at: 2026-12-25T18:28:16.171Z
---
Seen once in about 15 runs of heavy contention (Linux 7.0 cifs client, Samba 4.23.6 with directory leases, both processes on one mount), with the kernel's hung-task report: getdents holds the lock of <lock> and waits for the lock of the parent directory (open_cached_dir, path_to_dentry), rename onto <lock> holds the parent and waits for <lock>. Neither process can be killed, and work in that directory stops until a reboot. A kernel bug, not xflock's: any program that lists a directory while another replaces it can meet it. Today xflock lists <lock> at every poll and every release. Change: the ordinary cycle lists nothing; a waiter lists only a directory that stayed the same for the whole wait, at most once per holder. The mount option nohandlecache avoids the bug; document it. A report to the kernel developers is drafted; the owner decides whether it is sent. Blocks v0.1.

## Notes

State on 2026-12-25, 19:45 UTC. Ported to all three languages in PR #16 (XF-INS-05: a waiter lists <lock> at most once per holder, after 1 s; a release does not list it). CI at fb1ccab passes, with no hang and no call over 0.5 s in five workloads of ordinary use (job 160256868679).
CI jobs that fit this hang, both with code that listed <lock> at each contention: 160221968877 (PR #16 at 323bf50) and 160198272950 (PR #15 at a7d5736), processes in state D until the 30-minute limit. The listing process is not in the logs, so it is not proven.
Open: how often the one listing that is left can still hang. It is being measured. If it does, make the look rarer or drop it on Linux SMB; it is one small function per language (_look_on_smb, look_on_smb, lookOnSmbGen).
The report to the kernel developers is not written yet. The owner decides whether it is sent.
