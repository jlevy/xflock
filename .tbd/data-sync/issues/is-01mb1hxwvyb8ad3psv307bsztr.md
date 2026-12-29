---
type: is
id: is-01mb1hxwvyb8ad3psv307bsztr
title: "Linux SMB: acquire fails with NotADirectoryError when held/ briefly looks like a file (regression)"
kind: bug
status: closed
priority: 1
version: 4
labels:
  - pr-40
  - correctness
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T18:45:15.262Z
updated_at: 2026-12-29T19:25:28.355Z
closed_at: 2026-12-29T19:25:28.355Z
close_reason: "Fixed by a447740 and 570a82a on #40. All six Linux SMB jobs since then pass (#40 570a82aa6, #41 d984ed71f, two each on #43 ade4b4558 and b8a5bd3fc). Regression tests in the Python and Rust suites."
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
