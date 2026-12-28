---
type: is
id: is-01max55hw4768cqrddp65y9phe
title: "Phase 2b: Black-box conformance/cli/ suite, CI/make conformance/wheel verifiers, and CLI-first docs"
kind: feature
status: closed
priority: 1
version: 3
spec_path: docs/project/specs/active/plan-2026-12-27-post-v01-ergonomics-and-cli.md
delegate: antigravity-0f4aca5e@spud10.local
labels: []
dependencies: []
parent_id: is-01mawzran20y5n0j5et9a0brh8
hold: null
hold_until: null
review: null
created_at: 2026-12-28T01:45:16.931Z
updated_at: 2026-12-28T04:30:52.633Z
started_at: 2026-12-28T03:21:31.761Z
closed_at: 2026-12-28T04:30:52.633Z
close_reason: "Implemented and verified green across all 31 CI, Windows/macOS/Linux CLI conformance, and network-FS checks in stacked Phase 2 PR #28"
resolution: null
duplicate_of: null
---
Build conformance/cli/ testing installed-wheel xflock and python -P -m xflock on Linux/macOS/Windows, wire into make conformance and ci.yml, update verify_release_plan.py and verify_package.py for entry_points.txt + CLI smoke tests, and update README.md, docs/xflock-reference.md, and python/README.md to lead with xflock / uvx xflock.
