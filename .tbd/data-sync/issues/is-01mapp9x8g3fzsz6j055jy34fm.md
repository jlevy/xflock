---
type: is
id: is-01mapp9x8g3fzsz6j055jy34fm
title: Refuse the Windows device names that XF-NAM-02 misses
kind: task
status: closed
priority: 3
version: 2
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T13:30:04.432Z
updated_at: 2026-12-25T14:03:08.619Z
closed_at: 2026-12-25T14:03:08.619Z
close_reason: "Not needed: the owner decided on a small ASCII alphabet for lock names (xf-3xsp), which refuses the superscript digits and the dollar sign."
resolution: null
duplicate_of: null
---
COM and LPT with the superscript digits 1, 2 and 3, and CONIN$ and CONOUT$, pass the device rule of XF-NAM-02. Microsoft's page on naming files counts the superscript digits as part of device names. Decide before the first release, because a stricter name check later is a breaking change.
