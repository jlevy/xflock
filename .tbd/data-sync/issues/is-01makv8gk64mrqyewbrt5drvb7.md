---
type: is
id: is-01makv8gk64mrqyewbrt5drvb7
title: "Owner: configure the `release` GitHub environment and trusted publishers before the first v* tag"
kind: task
status: open
priority: 1
version: 11
spec_path: null
labels: []
dependencies: []
parent_id: null
created_at: 2026-12-24T10:58:58.276Z
updated_at: 2026-12-27T21:35:27.199Z
---

## Notes

All 3 OIDC Trusted Publishers (PyPI, crates.io, npm) are now live-proven end to end on v0.1.1 (run 52172870653) with 0 GitHub secrets on the 'release' environment. Only remaining action before closing xf-gk07: owner confirms the two short-lived v0.1.0 bootstrap tokens (xflock-v0.1.0-bootstrap) have been revoked in crates.io and npm account settings (and optional: enable trustpub_only on crates.io and disallow tokens on npm).
