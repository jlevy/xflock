---
type: is
id: is-01maphkqqzs3yfvmvf2tshm05q
title: "Design: other changes in #8 and #9"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:03.583Z
updated_at: 2026-12-27T16:39:29.011Z
closed_at: 2026-12-27T16:39:29.011Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 12. Other changes that land in #8 and #9

These come from findings filed on upper PRs but must be made low in the stack.

### `boot:<seconds>` grammar (#11 B14)

Decision: implement with one change from the suggestion. `<seconds>` matches `0|[1-9][0-9]{0,14}`: ASCII digits, no sign, space, underscore or leading zero, at most 15 digits. Fifteen digits are exact in an IEEE double and fit a signed 64-bit integer, so every port keeps a native integer type. The suggested pattern allows 19 digits, which exceeds `i64` and would leave the Rust difference in place; real values have 10 digits.

Two values match when they are identical strings (all three ports already do this), when both are exact kernel UUIDs equal ignoring case, or when both are `boot:<seconds>` values that satisfy the grammar and differ by at most 5 seconds. Nothing else matches.

Spec wording (owner #8), fourth bullet of `XF-LIV-01` in section 4 (`docs/xflock-spec.md:360-361`). Replace "(exact kernel UUIDs compared lowercase, or `boot:<seconds>` within `±5` s;" with:

```markdown
(identical strings; exact kernel UUIDs compared lowercase; or two `boot:<seconds>`
values within `±5` s, where each `<seconds>` MUST match `0|[1-9][0-9]{0,14}`: ASCII
digits only, with no sign, space, underscore, or leading zero;
```

- Python (owner #8), `_protocol.py:_boot_ids_match` (`:677`): keep the identity and UUID branches; test both suffixes against the grammar with a full-string match before `int()` (`re.fullmatch`, because `$` accepts a trailing newline).
- Vectors (owner #9), `liveness_rule6.json` `boot_id_cases`, each against `boot:100`: `boot:+100`, `boot: 100`, `boot:1_00`, `boot:0100`, Arabic-Indic digits, `boot:100\n`, and a 16-digit value: no match. `boot:+100` against itself: match (identical strings). `boot:95`: match. `boot:94`: no match. Two 15-digit values 5 apart: match.
- TypeScript (owner #11) `protocol.ts:bootIdsMatch` (`:1227`); Rust (owner #12) `protocol.rs:boot_ids_match` (`:1868`), which must test the grammar on bytes before `parse::<i64>()`.

### `/proc` text parsing (#11 B15)

Decision: now, only the real defect. Python (owner #8), `_protocol.py:_parse_linux_proc_stat` (`:732`): an `OverflowError` from `ticks / clk_tck` gives `(True, None, None)`, the same result as an unparsable `starttime`. The grammar alignment (separators, integer grammar, its vectors and its fuzz generator) is deferred as one post-merge change: every difference is unreachable with kernel output. When it is done, the direction for `mountinfo` is the opposite of the suggestion: the first line whose first field equals the mount ID decides, and a malformed line there gives "unknown". That is what Python does today and it is the conservative reading of "fail closed if mountinfo cannot be resolved". Rust and TypeScript will be aligned to Python, not the reverse.

### Python part of the release-handle rule (the rule, Rust and TypeScript: section 4)

Owner #8. These two changes are settled:

- `locking.py:190`: rename `_ForeignEntriesLeftoverError` to `ForeignEntriesLeftoverError` (still an `OSError`), give it the attributes `lock_path` and `entries`, and export it from `xflock/__init__.py`. Meaning, in the docstring: the owner record was retired and the handle is released; only removing the `<lock>` directory was blocked by the listed entries.
- `locking.py:xflock` (`:2657`), normal-exit path (`:2738`): when the release raises an `OSError` other than `ForeignEntriesLeftoverError`, add a note that names the lock path and the token and says how to release by token (the same text the body-exception path already adds at `:2724`), then re-raise. A release failure from a scoped helper must always name the lock and the token.

### Catalog and runner items in #9

- Five new catalog faults (four in section 1, one in section 2) and one reworded entry (section 2).
- `--require-capabilities` (11.2, #9 B6).
- Scenario `duplicate-key-owner-record-fails-closed` (section 3).
- The hidepid scenario `hidden-procfs-live-foreign-uid-never-dead`, its runner steps and the capability `linux_hidepid_two_uid`: section 7.1. (One scenario; no sticky-parent scenario.)
- The vector family `win_lock_path_cases`, the scenario `parent-directory-name-with-backslash` and the capability `backslash_in_names`: sections 5.1 and 5.2.
- Ledger rows for the two Python tests of section 4 (`test_scoped_release_error_names_lock_and_token`, `test_foreign_entries_leftover_error_is_public_and_marks_released`).
- In #8, from later sections: `_protocol._anchor_lock_path` (section 5.2) and the two Python tests of section 4.
