---
type: is
id: is-01max4t835ze73050f4znz1pmd
title: "Deferred: xflock inspect --token <TOKEN> for targeted token lookup on Linux SMB"
kind: feature
status: open
priority: 3
version: 1
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-28T01:39:06.467Z
updated_at: 2026-12-28T01:39:06.467Z
---
From PR #25 C16: optional read-only token-presence lookup via XF-INS-05 known-token rule so operators can check whether a specific token still holds a lock on Linux SMB mounts. Deferred past v0.2.0 to keep the initial CLI minimal.
