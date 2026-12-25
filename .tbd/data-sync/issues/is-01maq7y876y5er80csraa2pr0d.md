---
type: is
id: is-01maq7y876y5er80csraa2pr0d
title: "Remove the measuring jobs from #15"
kind: task
status: closed
priority: 2
version: 3
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maphksh60g1cmqskwecqgvga
hold: null
hold_until: null
created_at: 2026-12-25T18:38:16.806Z
updated_at: 2026-12-25T20:41:55.778Z
started_at: 2026-12-25T19:37:57.714Z
closed_at: 2026-12-25T20:41:55.778Z
close_reason: "All findings on #14 and #15 answered; at a231177 only the SMB job fails, for causes that #16 fixes (comment on #15). The measuring jobs are gone."
resolution: null
duplicate_of: null
---
They were only for the decisions in xf-1ton, which are taken.
- "SMB ordinary use" with devtools/netfs/usage_profile.py and usage-variant.patch: remove once the SMB change is measured.
- "NFS evidence" with nfs_layout_evidence.sh, nfs_view_probe.py and devtools/netfs/evidence/: remove.
- .github/workflows/verify-windows-rename.yml with win_rename_by_handle.py: remove.
Keep the loopback layout with two real NFS clients. Then rebase #16.
