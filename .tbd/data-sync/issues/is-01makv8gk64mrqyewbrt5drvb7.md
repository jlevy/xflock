---
type: is
id: is-01makv8gk64mrqyewbrt5drvb7
title: "Owner: configure the `release` GitHub environment and trusted publishers before the first v* tag"
kind: task
status: open
priority: 1
version: 9
spec_path: null
labels: []
dependencies: []
parent_id: null
created_at: 2026-12-24T10:58:58.276Z
updated_at: 2026-12-27T18:32:41.196Z
---

## Notes

GitHub 'release' environment (ID 32319871932, required reviewer jlevy, can_admins_bypass=false, tag policy v*) and 'Protect release tags' ruleset (ID 30645613) configured via gh api. Remaining one-time manual registry steps: PyPI Pending Trusted Publisher, crates.io bootstrap token (CARGO_REGISTRY_TOKEN), npm bootstrap token (NPM_TOKEN).
