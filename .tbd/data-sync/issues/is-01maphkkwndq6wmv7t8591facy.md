---
type: is
id: is-01maphkkwndq6wmv7t8591facy
title: "Design: duplicate JSON names and depth"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:07:59.637Z
updated_at: 2026-12-27T16:39:28.912Z
closed_at: 2026-12-27T16:39:28.912Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 3. Duplicate JSON keys and depth

Findings: #8 B3, #8 B5. Verified: all three parsers keep the last occurrence today (Python `json.loads` without `object_pairs_hook`; TypeScript `entries.set(key, val)`; Rust `map.insert`), and Python checks depth on the decoded value, so a deep subtree behind a duplicate key is not counted.

### Rule

- A record is invalid if any JSON object in it, at any nesting depth, has two members with the same name. This includes objects under unknown keys and objects inside arrays.
- Names are compared after resolving escape sequences, code point by code point, with no Unicode normalization and no case folding. An unpaired surrogate escape compares by its own value.
- Depth is counted on the JSON text: the top-level object is depth 1 and every `{` or `[` inside it adds 1, whether or not the reader uses the value.
- Writers must not emit duplicate names.
- A duplicate is malformed JSON for classification: `valid: false`, `unsupported_format: false`, also when the duplicated key is `format`.
- When a record has several defects, implementations need only agree that it is invalid. Vectors must not pin which defect is reported.

Why reject and not "last wins": the three languages happen to agree today, but a first-wins reader (a common choice in other JSON libraries, and an easy regression) would read a different `pid`, `host` or `boot_id` from the same bytes. One reader could then judge a holder dead that another sees alive. Rejecting at every level is also the only rule under which Python's post-decode depth check equals the count on the text, because nothing is discarded before the check.

Forward compatibility: unknown keys are still ignored, so a `v1.<minor>` writer can add fields. No conforming writer emits duplicates (all three serialize from a map). A hand-edited record with a duplicate becomes `invalid`: contenders fail closed and never reclaim it automatically. That is the existing behaviour for any corrupt record.

### Spec wording (owner #8)

Replace the first paragraph of section 2 (`XF-JSN-01`) in `docs/xflock-spec.md` with:

```markdown
`owner-<token>.json` is the sole JSON record format in `xflock/v1.0` [`XF-JSN-01`]: a
strict RFC 8259 UTF-8 JSON object (no UTF-8 BOM and no non-standard `NaN`, `Infinity`,
or `-Infinity` tokens anywhere, including unknown keys) whose serialized byte length
MUST NOT exceed **64 KiB** (65,536 bytes), whose JSON container (object/array) nesting
depth MUST NOT exceed **128**, and in which no object at any nesting depth has two
members with the same name.
Depth is counted on the JSON text: the top-level object is depth 1 and every `{` or `[`
inside it adds 1, whether or not a reader uses the value.
Member names are compared after resolving escape sequences, code point by code point,
with no Unicode normalization or case folding; an unpaired surrogate escape compares by
its own value.
Writers MUST NOT emit duplicate member names.
Readers MUST reject records larger than 64 KiB, container nesting depth greater than
128, a duplicate member name in any object (including objects under unknown keys),
invalid UTF-8, malformed or non-standard JSON, or non-object top-level values.
Two readers must never see different values for one field of the same record, so a
duplicate name is rejected and never resolved by position.
Readers MUST validate ignored unknown numeric fields for RFC 8259 syntax without
failing on arbitrary-length digit counts (do not require converting ignored unknown
numbers to host-native or digit-capped integers).
```

### Per language

- Python (owner #8), `_protocol.py:_parse_owner_record_with_detail`: pass `object_pairs_hook=` a function that builds the dict and raises `ValueError` on a repeated key. `ValueError` is already caught and classified as invalid. `_within_json_depth(decoded, 128)` stays as it is.
- TypeScript (owner #11), the strict JSON parser in `protocol.ts` (object branch, `entries.set(key, val)` at `:744`): fail when `entries.has(key)`. JavaScript strings already hold unpaired surrogates, so the comparison is exact.
- Rust (owner #12), `protocol.rs:JsonParser::parse_object` (`:1108`) and `parse_string` (`:1197`): a Rust `String` cannot hold an unpaired surrogate, so the key text is not a faithful comparison key. For object keys, also keep the UTF-16 code units of the unescaped name (`Vec<u16>`, in which an unpaired surrogate keeps its value and an escaped pair equals the raw character). Keep a set of these per object and fail on a repeat. Keys with an unpaired surrogate stay out of the value map, as now (`:1133`).

### Tests

Vectors in `conformance/vectors/owner_records.json`, generated in #9 (`devtools/generate_vectors.py`). All expect `{"valid": false, "unsupported_format": false}` unless marked valid:

| Case id | Content |
| --- | --- |
| `rec-invalid-dup-top-level-key` | `token` twice with the same value |
| `rec-invalid-dup-format-v2-then-v1` | `format` twice: `xflock/v2.0` then `xflock/v1.0` |
| `rec-invalid-dup-key-in-owner` | `pid` twice inside `owner` with different values |
| `rec-invalid-dup-key-in-unknown-object` | `{"x":{"a":1,"a":2}}` beside the normal fields |
| `rec-invalid-dup-key-in-array-element` | `{"x":[{"a":1,"a":2}]}` beside the normal fields |
| `rec-invalid-dup-key-escaped-equal` | `pid` and `p\u0069d` inside `owner` |
| `rec-invalid-dup-key-unpaired-surrogate` | `"\ud800"` twice in an unknown object |
| `rec-invalid-dup-key-escaped-surrogate-pair` | a raw U+1F600 name and `"\ud83d\ude00"` in an unknown object |
| `rec-valid-distinct-unpaired-surrogate-keys` | `"\ud800"` and `"\ud801"` in an unknown object: valid |
| `rec-valid-keys-differ-only-by-normalization` | `"\u00e9"` and `"e\u0301"` in an unknown object: valid |
| `rec-invalid-dup-key-hides-depth-129` | an unknown key twice: first value nested to depth 129, second value `0` |
| `rec-valid-depth-128-objects`, `rec-invalid-depth-129-objects` | boundary pair for object nesting; replaces `rec-invalid-deep-nesting` (update the one ledger row that cites it) |

One Tier 2 scenario in `conformance/scenarios/core_scenarios.json` (owner #9), `duplicate-key-owner-record-fails-closed`, built from existing step kinds: `write_owner` with a `raw_json` record that is valid except that `owner` has `pid` twice, then `acquire` with `timeout: 0.0` expecting `{"ok": false, "error_kind": "timeout", "holder_state": "invalid"}`, then `assert_exists` on the owner file. A first-wins or last-wins reader would report `unknown` (foreign host) instead. `spec_ids`: `XF-JSN-01`.

#13 adds a fuzz generator for duplicate names (top level, nested, escaped-equal, hiding depth) with a seeded-divergence regression test.

### Order and risks

- Order: #8 (spec, Python), #9 (vectors, scenario; only Python evaluates them there), #11 (TypeScript parser must pass the new vectors), #12 (Rust parser), #13 (fuzz generator).
- Risk: a record written by a non-conforming third-party tool with duplicate names is now `invalid` where it used to parse. No such writer is known, and the failure is closed and loud.
