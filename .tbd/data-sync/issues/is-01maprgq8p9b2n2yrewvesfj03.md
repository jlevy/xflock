---
type: is
id: is-01maprgq8p9b2n2yrewvesfj03
title: "Owner record: exactly what a v1.0 writer emits, with ASCII fields"
kind: task
status: in_progress
priority: 1
version: 2
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
created_at: 2026-12-25T14:08:44.822Z
updated_at: 2026-12-25T15:10:22.064Z
---
R2 and R3. A reader parses, serializes again and compares bytes; any difference is invalid and is never reclaimed. Removes the hand-written JSON parsers' rules, the Unicode text class, lock_name and the boot:<seconds> form. create_time becomes integer microseconds. Reverses the decision on duplicate names and depth in xf-fffb. Waits for the owner. Report: https://github.com/jlevy/xflock/pull/15#issuecomment-8068314083

## Notes

Decided by the owner in principle: "JSON parsing itself should be extremely simple by design, so it should be identical across languages." Next: the smallest record and reader, as a prototype in all three languages. A record that does not match exactly counts as held and is never reclaimed. Goes into a PR on top of #15.
