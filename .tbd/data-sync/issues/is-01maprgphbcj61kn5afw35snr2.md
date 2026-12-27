---
type: is
id: is-01maprgphbcj61kn5afw35snr2
title: Tighten loose requirements before the first release
kind: epic
status: closed
priority: 1
version: 13
spec_path: docs/project/specs/done/plan-2026-12-24-cross-language-conformance-and-ports.md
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
review: null
created_at: 2026-12-25T14:08:44.075Z
updated_at: 2026-12-27T16:39:31.661Z
closed_at: 2026-12-27T16:39:28.187Z
close_reason: "Completed in PR #16 (ec37fc0) and PR #17 (0e3fe92): permanent sidecar, strict age/name pruning (XF-PRN-02/03/04), aligned Windows path and Linux /proc grammars, and pre-v0.1 requirement tightening. Deferred post-v0.1 tooling cleanup (xf-m8n7) moved under xf-kw0u."
resolution: null
duplicate_of: null
---
From the senior review xf-sal1, with the full report and two corrections: https://github.com/jlevy/xflock/pull/15#issuecomment-8068314083. The owner's principle: question the requirement before handling the corner case (docs/development.md). Each child changes the specification or the record format, which is cheap only before a release.

## Notes

The owner: "If you understand the principle here, and the need for reducing the complexity and maintaining the value of a library like this, then you don't need to ask my decision on each case, because it will be obvious." The principles are in docs/development.md: inherent complexity is acceptable, complexity from a decision in the specification is not; support only common and reliable file systems; every version reads all older records.
