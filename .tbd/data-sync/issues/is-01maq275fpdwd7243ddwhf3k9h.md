---
type: is
id: is-01maq275fpdwd7243ddwhf3k9h
title: Linux SMB client can hang for good when one process lists a lock directory and another renames onto it
kind: bug
status: closed
priority: 1
version: 10
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01mapyafe9ccwjexf9atg1pbqm
child_order_hints:
  - is-01maq7y67t5c2az5240jfz7564
hold: null
hold_until: null
created_at: 2026-12-25T16:58:17.462Z
updated_at: 2026-12-25T22:50:12.852Z
started_at: 2026-12-25T18:28:16.171Z
closed_at: 2026-12-25T22:50:12.852Z
close_reason: "Done on #16 at 4989851: Reviews A to E answered, Linux SMB change carried out, tested on real Samba and reviewed, CI green."
resolution: null
duplicate_of: null
---
Seen once in about 15 runs of heavy contention (Linux 7.0 cifs client, Samba 4.23.6 with directory leases, both processes on one mount), with the kernel's hung-task report: getdents holds the lock of <lock> and waits for the lock of the parent directory (open_cached_dir, path_to_dentry), rename onto <lock> holds the parent and waits for <lock>. Neither process can be killed, and work in that directory stops until a reboot. A kernel bug, not xflock's: any program that lists a directory while another replaces it can meet it. Today xflock lists <lock> at every poll and every release. Change: the ordinary cycle lists nothing; a waiter lists only a directory that stayed the same for the whole wait, at most once per holder. The mount option nohandlecache avoids the bug; document it. A report to the kernel developers is drafted; the owner decides whether it is sent. Blocks v0.1.

## Notes

2026-12-25: carried out on #16 (291e07e..5f78a07), CI green at ff38664 incl. the real Samba job. Real Samba 4.23.6, guest kernel 7.0, at 5f78a07, Python: 12 waiters on one mount for 10 minutes, 1007 holds, 76 holders killed while holding, 0 overlaps, 0 takeovers, 0 listings or opens in <lock> (counted by an audit hook), no hang. 41 acquires reached their 20 s timeout. Two mounts with 4 workers each for 15 minutes (104461c): 3864 acquires, no stall over 2 s. Rust and TypeScript ran on a real client only in the mixed CI job. Close after the review of #16 that is under way (xf-4csm).
