---
type: is
id: is-01manyxc0b47bz0eayy1svpnfw
title: "PR #12 B7: Forking during the first-ever xflock call can hang the child in Once"
kind: bug
status: closed
priority: 3
version: 2
labels: []
dependencies: []
parent_id: is-01manyxafemnfv7gsqbabm0yj8
created_at: 2026-12-25T06:41:16.299Z
updated_at: 2026-12-25T12:09:34.445Z
closed_at: 2026-12-25T12:09:34.445Z
close_reason: "Done on the PR branch of the stack #8 to #13; it reaches main when the stack merges. What changed, the commits and the tests are in the disposition reply on the PR that raised the finding."
resolution: null
duplicate_of: null
---
Severity: Low. Where: `rust/src/liveness.rs:32`. PR #12, review https://github.com/jlevy/xflock/pull/12#pullrequestreview-6503014763
