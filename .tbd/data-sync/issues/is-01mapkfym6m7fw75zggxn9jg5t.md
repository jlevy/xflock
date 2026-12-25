---
type: is
id: is-01mapkfym6m7fw75zggxn9jg5t
title: "Decide: may a lock name contain a colon on Windows?"
kind: task
status: in_progress
priority: 1
version: 4
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T12:40:56.710Z
updated_at: 2026-12-25T14:00:33.706Z
---
On NTFS, name::$INDEX_ALLOCATION is another spelling of the directory name. The name check (XF-NAM-01 to XF-NAM-03) accepts a colon in all three ports, so two spellings can mean one lock, and the reserved name of an administration directory can be spelled with the suffix. Found by reading, not run on Windows. Decide whether the check refuses a colon (on Windows only, or everywhere), and pin it with vectors and a Windows test. Raised after Review D of #9.

## Notes

Evidence from CI at d94152b: the NTFS test ran on windows-latest and passed (both alias spellings are the directory, no sidecar of a name with a colon can be made). SMB job lines 830-831 show how Samba stores a:b made through a Linux mount:    a 357 200 242   b. Rule is in PR #15, tentative until the owner confirms.
