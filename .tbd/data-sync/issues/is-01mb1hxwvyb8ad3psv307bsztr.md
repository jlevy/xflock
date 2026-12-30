---
type: is
id: is-01mb1hxwvyb8ad3psv307bsztr
title: "Linux SMB: acquire fails with NotADirectoryError when held/ briefly looks like a file (regression)"
kind: bug
status: open
priority: 1
version: 13
labels:
  - pr-40
  - correctness
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T18:45:15.262Z
updated_at: 2026-12-30T15:04:27.141Z
closed_at: null
close_reason: null
resolution: null
duplicate_of: null
---
Regression from 0b39cc0 (fix for A2/A3), in Python, Rust, and TypeScript. CI: the Linux SMB job fails on #40 at 8e1532af9 (job 162721714060) and on #43 at 7aaa3f2ec (job 162721707562). A waiter gets NotADirectoryError "lock held path .../held is not a directory" while others hold and release. No two holders.

Cause: on Linux SMB, <lock>/held can show for a moment as a regular file. _lstat_dir_or_recheck_smb then checks again for up to 2 s, but only if the path is on SMB. The new _linux_mount_kind asks statfs on held itself, which can fail while held is renamed or removed. The answer is then "unknown", so the path counts as not on SMB and the error is raised at once. Before, the type of the parent decided.

Reproduced locally with a faked statfs: c2d00410a recovers after 0.3 s, 7aaa3f2ec fails at once.

Smallest fix: keep the strict answer in _may_look_into, which is what A2 needs, and let only _is_linux_smb_filesystem fall back to the parent. Same change in rust/src/fs.rs (is_linux_smb_filesystem) and typescript/src/fs.ts (isLinuxSmbFilesystem). With this patch the local reproduction recovers and test_xflock, test_v03_f02, test_v03_ergonomics, test_v02_ergonomics, and test_tier5_hardening pass. Not run on a real SMB mount, and not tried in Rust or TypeScript. Please add a test in which held shows as a file and its statfs fails.

diff --git a/python/src/xflock/_fs.py b/python/src/xflock/_fs.py
index 712b245..ca5f854 100644
--- a/python/src/xflock/_fs.py
+++ b/python/src/xflock/_fs.py
@@ -662,8 +662,14 @@ def _linux_mount_kind(path: Path) -> Literal["other", "linux_smb", "unknown"]:
 
 
 def _is_linux_smb_filesystem(path: Path) -> bool:
-    """Return `True` iff `path`'s filesystem is confirmed Linux CIFS/SMB."""
-    return _linux_mount_kind(path) == "linux_smb"
+    """
+    Return `True` iff `path`'s filesystem is Linux CIFS/SMB. If `path` cannot be classified, as a
+    stale or vanishing entry on SMB cannot, its parent decides.
+    """
+    kind = _linux_mount_kind(path)
+    if kind == "unknown":
+        kind = _linux_mount_kind(path.parent)
+    return kind == "linux_smb"
 
 
 def _may_look_into(path: Path) -> bool:

## Notes

A second SMB job at 7aaa3f2ec (162722103662) failed with the same error. This time it was the kill test of the mixed-language run, and the error came through a driver process (error_kind not_a_directory) instead of the in-process Python worker. The same step had passed at c2d00410a.

Fix a447740 and tests 570a82a (#40) read at #43 head ade4b4558: a failed statfs on an existing path now counts as SMB if the parent is SMB, in all three languages. The local reproduction recovers again (Python). The bug is intermittent, so close only after the SMB jobs on #40, #41, and #43 pass.

Reopened: Same error again in the Linux SMB job on #43 at b516638b0 (docs-only commit), after the fix.

Reopened: job 162866960478 on #43 at b516638b0. That commit changes documentation only. The mixed-language SIGKILL stress failed; the error text is that of the Rust port, which already has the a447740 fix. No two holders (overlaps=0). First failure in about 30 stress runs (8 SMB jobs) since the fix. No failure of this kind found in the failed network runs from before 0b39cc0. A re-run would probably pass and show nothing.

What is known: a447740 closed a real gap. In Linux v7.0, cifs statfs opens the path on the server (cifs_statfs, smb2_queryfs), so it fails if held was just renamed or removed.

Cause not known. Two ways are left to reach this error in lstat_dir_or_recheck_smb_mode:
1. The recheck ran for the full SMB_NOT_A_DIR_RECHECK_S (2 s) and held still looked like a file. The limit assumes that attributes expire after actimeo (1 s). The kernel does not revalidate an inode while it has a read lease, and a killed process can leave a file open on the server. Not proved.
2. The type check failed for both held and <lock>, so the path counted as not on SMB.

Next step: make the error say how long the recheck ran and what the type check returned (all three languages, or at least in the test drivers), then repeat the mixed SMB SIGKILL stress until it fails. Do not raise the 2 s limit without this evidence: a real file at held would then take longer to report, and it would not help in case 2.

More on case 1, from Linux v7.0 fs/smb/client/inode.c: cifs_dentry_needs_reval returns false for an inode marked CIFS_INO_DELETE_PENDING, before it looks at the age of the attributes, and also for one with a read lease. So actimeo does not bound every stale answer. This makes case 1 possible, but does not show that it happened here.

18ffae5d2 (#43) raises the recheck limit from 2 s to 4 s in all three languages. This can help only in case 1, and only if the stale answer ends within 4 s. The new comment says that stale answers last about 2.0 to 3.2 s, but neither the commit nor this bead has a measurement for that. The error still does not say how long the recheck ran or what the type check returned, so the next failure will not show the cause either. Please add that detail, and the source of the numbers.

The failure rate was about 1 in 33 stress runs, so a few green jobs show little: it takes about 100 clean stress runs (25 SMB jobs) to be reasonably sure. The change is on #43, but the code belongs to #40, so #40 and #41 still have the 2 s limit.

With the 4 s limit: 8 clean stress runs so far (one SMB job each at 18ffae5d2 and 05a4b5f53, 4 runs per job). About 100 are needed. Cause still not known, no detail added to the error yet.

With the 4 s limit: 24 clean stress runs by f71190d94 (6 SMB jobs on #43). Cause still not known.

2026-12-30: stack 42 was merged to main (5d1f7dce2) with this open. It no longer blocks a merge; settle it before the v0.3.0 release, or list it as a known issue.

2026-12-30: v0.3.0 shipped at 05b7240 with the 4 s limit (32 clean Linux SMB stress runs so far across 8 SMB jobs including release.yml rehearsal 52695326609 and live release 52696917216). Kept open for post-v0.3.0 diagnostic detail in the NotADirectoryError message (elapsed recheck time and mount classification) and ~100-run stress verification.
