---
type: is
id: is-01mapgyp9d4n2pgd5ngrfyy81y
title: "Release: exchange the OIDC token with each registry before any upload"
kind: task
status: open
priority: 3
version: 2
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T11:56:33.964Z
updated_at: 2026-12-25T12:09:40.165Z
---
From #13 B8. A preflight job that fails the release before the first upload if a registry would refuse it.

## Notes

Can only be built once the registries' trusted publishers exist.
