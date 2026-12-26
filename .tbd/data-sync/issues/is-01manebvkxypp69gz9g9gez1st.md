---
type: is
id: is-01manebvkxypp69gz9g9gez1st
title: Linux cifs.ko serverino-autodisable S_IFREG window on .locktmp can exceed 30ms _lstat_dir_or_recheck_smb cap
kind: bug
status: closed
priority: 2
version: 2
labels: []
dependencies: []
created_at: 2026-12-25T01:52:05.244Z
updated_at: 2026-12-26T04:52:11.542Z
closed_at: 2026-12-26T04:52:11.542Z
close_reason: "Merged into main on 2026-12-26 with PRs #8 to #17; CI green at 0e3fe92."
resolution: null
duplicate_of: null
---
Observed in PR #13 live 3-language Loopback SMB 3.0 run 51703674774 (job 159830860358): worker=0 (Python) got NotADirectoryError('lock administration path is not a directory: .../.xflock-oracle-*.lock.locktmp') right as Linux cifs.ko logged 'Autodisabling the use of server inode numbers' (~53ms between mounts). _lstat_dir_or_recheck_smb (python/src/xflock/_fs.py:686, rust/src/locking.rs, typescript/src/locking.ts) only retries 3x10ms (30ms) on SMB, whereas lock_path uses _SMB_NOT_A_DIR_RECHECK_S=2.0s. Widen SMB recheck budget across Python/Rust/TS post-Stack #10.
