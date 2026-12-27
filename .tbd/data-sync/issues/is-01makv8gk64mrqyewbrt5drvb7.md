---
type: is
id: is-01makv8gk64mrqyewbrt5drvb7
title: "Owner: configure the `release` GitHub environment and trusted publishers before the first v* tag"
kind: task
status: closed
priority: 1
version: 12
spec_path: null
labels: []
dependencies: []
parent_id: null
review: null
created_at: 2026-12-24T10:58:58.276Z
updated_at: 2026-12-27T22:17:21.525Z
closed_at: 2026-12-27T22:17:21.525Z
close_reason: "Completed all GitHub and registry release security setup: GitHub 'release' environment (ID 32319871932) and 'Protect release tags' ruleset (ID 30645613) live, 100% tokenless OIDC Trusted Publishing live-proven across PyPI, crates.io, and npm on v0.1.1 (run 52172870653) with 0 GitHub secrets, and owner confirmed both temporary v0.1.0 bootstrap tokens revoked on crates.io and npm."
resolution: null
duplicate_of: null
---

## Notes

All 3 OIDC Trusted Publishers (PyPI, crates.io, npm) are now live-proven end to end on v0.1.1 (run 52172870653) with 0 GitHub secrets on the 'release' environment. Only remaining action before closing xf-gk07: owner confirms the two short-lived v0.1.0 bootstrap tokens (xflock-v0.1.0-bootstrap) have been revoked in crates.io and npm account settings (and optional: enable trustpub_only on crates.io and disallow tokens on npm).
