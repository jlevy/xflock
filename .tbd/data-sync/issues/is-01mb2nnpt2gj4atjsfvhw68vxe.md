---
type: is
id: is-01mb2nnpt2gj4atjsfvhw68vxe
title: README example test still uses state/index.json after the example was renamed
kind: bug
status: closed
priority: 2
version: 2
labels:
  - pr-43
  - tests
dependencies: []
created_at: 2026-12-30T05:09:55.650Z
updated_at: 2026-12-30T05:32:42.996Z
closed_at: 2026-12-30T05:32:42.996Z
close_reason: "Fixed by 657e9a267 (#43, tests only). All jobs on #43 pass."
resolution: null
duplicate_of: null
---
CI: "Build and smoke-test Python package" fails on #43 at 42e22c359 (job 163045603812) in test_readme_read_modify_write_example_preserves_state_on_read_io_error. The normal Python test jobs run the same test.

The commit renames the state file in the python/README.md example from state/index.json to state/counter.json. The test runs that example, but prepares and watches state/index.json. So its simulated read error never happens.

Fix, tried locally: in python/tests/test_xflock.py line 2887, use "counter.json" instead of "index.json". The README tests then pass. No library change.
