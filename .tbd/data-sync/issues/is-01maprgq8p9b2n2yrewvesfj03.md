---
type: is
id: is-01maprgq8p9b2n2yrewvesfj03
title: "Owner record: exactly what a v1.0 writer emits, with ASCII fields"
kind: task
status: in_progress
priority: 1
version: 3
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
created_at: 2026-12-25T14:08:44.822Z
updated_at: 2026-12-25T15:10:49.976Z
---
R2 and R3. A reader parses, serializes again and compares bytes; any difference is invalid and is never reclaimed. Removes the hand-written JSON parsers' rules, the Unicode text class, lock_name and the boot:<seconds> form. create_time becomes integer microseconds. Reverses the decision on duplicate names and depth in xf-fffb. Waits for the owner. Report: https://github.com/jlevy/xflock/pull/15#issuecomment-8068314083

## Notes

Direction corrected by the owner: "we should have a simple, strict parser and forward compatible schemas". So: a flat JSON object read with the standard parser of the language, one check per known field, unknown keys ignored, another major version counts as held. This replaces the exact-bytes idea of the review. Design and prototype in work; goes into a PR on top of #15.
