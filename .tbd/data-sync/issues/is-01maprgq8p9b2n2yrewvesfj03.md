---
type: is
id: is-01maprgq8p9b2n2yrewvesfj03
title: "Owner record: exactly what a v1.0 writer emits, with ASCII fields"
kind: task
status: in_progress
priority: 1
version: 5
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
created_at: 2026-12-25T14:08:44.822Z
updated_at: 2026-12-25T15:44:08.945Z
---
R2 and R3. A reader parses, serializes again and compares bytes; any difference is invalid and is never reclaimed. Removes the hand-written JSON parsers' rules, the Unicode text class, lock_name and the boot:<seconds> form. create_time becomes integer microseconds. Reverses the decision on duplicate names and depth in xf-fffb. Waits for the owner. Report: https://github.com/jlevy/xflock/pull/15#issuecomment-8068314083

## Notes

Prototype works in all three languages (not pushed yet; the PR on top of #15 waits for the file system design, xf-vkkn, because one candidate there puts the owner into a name). Net -5,634 lines. One flat JSON object of nine members: xflock (version, from 1), token, host, pid, machine_id, boot_id, pidns, timens, start; ASCII, integers below 2^53, null for unknown. Python uses json.loads and TypeScript JSON.parse, both without additions; Rust keeps a reader of 93 lines for this flat form, so that users get no new dependency. A higher version counts as held, with a message to upgrade. Still to do: conformance scenarios, test ledger, liveness on `start` directly, macOS and Windows runs, documents. Visible: after a crash, a lock whose holder has a host name outside [A-Za-z0-9._-] is not reclaimed automatically.
