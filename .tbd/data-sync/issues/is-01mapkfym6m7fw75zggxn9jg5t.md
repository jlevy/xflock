---
type: is
id: is-01mapkfym6m7fw75zggxn9jg5t
title: "Decide: may a lock name contain a colon on Windows?"
kind: task
status: in_progress
priority: 1
version: 5
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T12:40:56.710Z
updated_at: 2026-12-25T14:03:08.354Z
---
On NTFS, name::$INDEX_ALLOCATION is another spelling of the directory name. The name check (XF-NAM-01 to XF-NAM-03) accepts a colon in all three ports, so two spellings can mean one lock, and the reserved name of an administration directory can be spelled with the suffix. Found by reading, not run on Windows. Decide whether the check refuses a colon (on Windows only, or everywhere), and pin it with vectors and a Windows test. Raised after Review D of #9.

## Notes

Decided by the owner: lock names are not important, a small alphabet is enough. Rule: ^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$, no trailing dot, no Windows device name (CON, PRN, AUX, NUL, COM1-9, LPT1-9 before the first dot). It replaces the refusal lists, the sidecar pattern and the length that depended on the file system. Evidence for the reason, CI at d94152b: NTFS treats x.lock::$INDEX_ALLOCATION as x.lock; Samba stores a colon made through a Linux mount as U+F022. In work for PR #15.
