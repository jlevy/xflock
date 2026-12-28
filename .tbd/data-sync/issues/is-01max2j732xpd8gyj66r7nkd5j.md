---
type: is
id: is-01max2j732xpd8gyj66r7nkd5j
title: Make the fs.Stats timestamp precision test portable to HFS+
kind: bug
status: open
priority: 3
version: 2
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-28T00:59:46.143Z
updated_at: 2026-12-28T11:42:07.419Z
---
Observed during review of PR #25 at 550df1f. The unchanged TypeScript test typescript/tests/xflock.test.ts:2433-2446 assumes mtimeMs has a fractional millisecond. With TMPDIR on HFS+, node v24.19.0 fs.utimesSync(f, 1e9, 1e9 + 0.123456) read back as mtimeMs=1000000000000 via native fs.lstatSync. The fixture fails before checking xflock. Compare the real stat values on every filesystem and cover fractional conversion independently on a suitable fixture. The PR is design-only.
