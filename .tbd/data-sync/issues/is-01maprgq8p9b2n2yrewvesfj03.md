---
type: is
id: is-01maprgq8p9b2n2yrewvesfj03
title: "Owner record: exactly what a v1.0 writer emits, with ASCII fields"
kind: task
status: closed
priority: 1
version: 7
labels: []
dependencies: []
parent_id: is-01maprgphbcj61kn5afw35snr2
created_at: 2026-12-25T14:08:44.822Z
updated_at: 2026-12-25T16:57:24.708Z
closed_at: 2026-12-25T16:57:24.708Z
close_reason: "Done in PR #16 (https://github.com/jlevy/xflock/pull/16), in all three languages. CI on macOS and Windows is followed on the PR."
resolution: null
duplicate_of: null
---
R2 and R3. A reader parses, serializes again and compares bytes; any difference is invalid and is never reclaimed. Removes the hand-written JSON parsers' rules, the Unicode text class, lock_name and the boot:<seconds> form. create_time becomes integer microseconds. Reverses the decision on duplicate names and depth in xf-fffb. Waits for the owner. Report: https://github.com/jlevy/xflock/pull/15#issuecomment-8068314083

## Notes

v0.1 keeps today's protocol, so the owner record stays a JSON file, and the prototype is now finished for the PR on top of #15: conformance scenarios, test ledger, liveness on start directly, documents. See the first report in the description of the epic xf-i1hf.
