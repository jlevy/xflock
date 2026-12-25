---
type: is
id: is-01mapadsb499bmf3xkj9hkp3z4
title: "TypeScript on Windows: acquire replaces a regular file at the lock path and destroys it"
kind: bug
status: open
priority: 1
version: 1
labels: []
dependencies: []
created_at: 2026-12-25T10:02:28.580Z
updated_at: 2026-12-25T10:02:28.580Z
---
Found by the first Windows Tier 2 run with TypeScript (CI of PR #13, scenario refuse-symlink-file-and-foreign-dir step 2). fs.renameSync replaces an existing file on Windows. Violates XF-PUB-03. Fix in PR #11.
