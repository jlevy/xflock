---
type: is
id: is-01maprgphbcj61kn5afw35snr2
title: Tighten loose requirements before the first release
kind: epic
status: open
priority: 1
version: 10
labels: []
dependencies: []
parent_id: is-01makt5gyqdj4v474s33pvxn8k
child_order_hints:
  - is-01maprgpx36brbw3vv36xnemqw
  - is-01maprgq8p9b2n2yrewvesfj03
  - is-01maprgqmeh34hfx44tts7n523
  - is-01maprgqyzt63g2yf5x0b6yn23
  - is-01maprgratgysxhw32yde6z4sm
  - is-01maprgrqnejtgnp740j23q6h6
  - is-01mapwevp3wa2j41yfq9tfwt9y
  - is-01mapy5vnje9f7cgv4k24d5g2c
created_at: 2026-12-25T14:08:44.075Z
updated_at: 2026-12-25T15:47:40.337Z
---
From the senior review xf-sal1, with the full report and two corrections: https://github.com/jlevy/xflock/pull/15#issuecomment-8068314083. The owner's principle: question the requirement before handling the corner case (docs/development.md). Each child changes the specification or the record format, which is cheap only before a release.

## Notes

The owner on record parsing and versions: "This is another example of creating complexity that doesn't need to exist." The senior reviewer now checks all 45 XF-* requirements: what fails for a real user without it; keep, loosen or remove.
