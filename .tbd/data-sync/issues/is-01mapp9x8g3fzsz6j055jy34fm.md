---
type: is
id: is-01mapp9x8g3fzsz6j055jy34fm
title: Refuse the Windows device names that XF-NAM-02 misses
kind: task
status: open
priority: 3
version: 1
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T13:30:04.432Z
updated_at: 2026-12-25T13:30:04.432Z
---
COM and LPT with the superscript digits 1, 2 and 3, and CONIN$ and CONOUT$, pass the device rule of XF-NAM-02. Microsoft's page on naming files counts the superscript digits as part of device names. Decide before the first release, because a stricter name check later is a breaking change.
