---
type: is
id: is-01makv8gk64mrqyewbrt5drvb7
title: "Owner: configure the `release` GitHub environment and trusted publishers before the first v* tag"
kind: task
status: open
priority: 1
version: 10
spec_path: null
labels: []
dependencies: []
parent_id: null
created_at: 2026-12-24T10:58:58.276Z
updated_at: 2026-12-27T20:51:57.734Z
---

## Notes

v0.1.0 published cleanly across PyPI, crates.io, npm, and GitHub Release (run 52167954768). GitHub 'release' environment (ID 32319871932), 'Protect release tags' ruleset (ID 30645613), and PyPI OIDC Trusted Publisher are live. Deleted CARGO_REGISTRY_TOKEN and NPM_TOKEN from GitHub 'release' environment (0 secrets remain). Remaining owner browser actions before closing xf-gk07: (1) bind crates.io Trusted Publisher for jlevy/xflock (release.yml, env release) and revoke xflock-v0.1.0-bootstrap on crates.io; (2) bind npm Trusted Publisher for jlevy/xflock (release.yml, env release) and revoke xflock-v0.1.0-bootstrap on npm.
