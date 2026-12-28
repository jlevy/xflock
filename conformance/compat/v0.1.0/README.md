# Frozen `v0.1.0` Wire-Compatibility Baseline

This directory contains an immutable snapshot of the Layer 0 conformance vectors exported
directly from the published `v0.1.0` git tag:

- `owner_records.json` — `f01` owner record grammar, parser, and format-versioning cases
- `tokens.json` — token grammar, protocol filenames, and UTC timestamp extraction cases
- `hmac_machine_id.json` — `machine_id` HMAC-SHA256 normalization and digest vectors
- `names_and_paths.json` — lock-name (`XF-NAM-02`) and path (`XF-NAM-04`) cases accepted
  by `v0.1.0`

**Do not edit these fixtures.** `conformance/tests/test_compat_v010.py` runs these frozen
`v0.1.0` files against the current implementation on every `make check` so future versions
keep reading `v0.1.0` `f01` owner records, validating `v0.1.0` tokens and lock names, and
coexisting cleanly with `v0.1.0` peers on shared directories.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
