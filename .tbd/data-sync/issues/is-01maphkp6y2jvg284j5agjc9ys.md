---
type: is
id: is-01maphkp6y2jvg284j5agjc9ys
title: "Design: remaining findings on #8"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:02.014Z
updated_at: 2026-12-27T16:39:28.973Z
closed_at: 2026-12-27T16:39:28.973Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 11.1 Remaining findings on #8

| Finding | Decision |
| --- | --- |
| #8 B1 | Implement: section 1. Owner #8 |
| #8 B2 | Implement as suggested (first option). `_fs.py`: `import ctypes` at module import time inside `try/except ImportError` with `None` as fallback; `_import_ctypes()` returns that name. Add the slow-import fork regression test from the finding (a `meta_path` hook that sleeps in `find_spec("_ctypes")`). Add `test_no_function_level_imports_on_lock_paths`: an AST check that `python/src/xflock/*.py` has no import inside a function except `msvcrt` and `winreg` (Windows only, where there is no fork). The existing `test_import_and_xflock_work_without_ctypes` keeps passing (its subprocess half blocks `ctypes` and the guarded import absorbs that); change its AST half to require that a module-level `ctypes` import sits inside `try/except ImportError`. Reword the `_fs.py` docstring and `docs/xflock-notes.md:103` ("imported lazily"): the property that `import xflock` works without `_ctypes` is kept. Cost measured here: 3 to 7 ms of import time, once per process. Owner #8 |
| #8 B3 | Implement: section 3. Owner #8, vectors #9 |
| #8 B4 | Implement: section 2. Owner #8 |
| #8 B5 | Implement: section 3 (reject, not last-wins). Owner #8 |
| #8 B6 | Implement differently: correct matrix row 13 (Python passes paths to `os.*` and `CreateFileW` unchanged, so it needs `LongPathsEnabled` or a caller-supplied `\\?\` path) and add a plain long-path Windows test: Rust and TypeScript must pass always; Python must pass when the registry value `LongPathsEnabled` is 1 and is skipped with that reason when it is 0. Normalizing in Python is deferred to a bead: it needs a Windows host with long paths disabled to verify. Owner #13 for both, because a matrix table row is one line and #13 rewrites every row; an edit in #8 would only conflict. Rule for the whole stack: #8 appends new matrix sections, table rows change only in #13 |
| #8 B7 | Implement as suggested: on s390x read `f_type` as a native 32-bit unsigned value; correct the comment; unit-test the decode helper with the machine name passed in. Fails closed today, so low risk. Owner #8 |
| #8 B8 | Implement as suggested: `_protocol._normalize_windows_machine_id` returns `None` when the value cannot be encoded, with a Python unit test. No shared vector: `windows_cases` carry `raw_utf8` strings, and a JSON string with an unpaired surrogate cannot be loaded by the Rust vector test. #11: `normalizeWindowsMachineId` (`protocol.ts:1202`) returns `null` for a string with an unpaired surrogate, with a unit test (the `lib` is ES2022, so test with a regular expression, not `isWellFormed()`). Rust already rejects it at `liveness.rs:430` (`String::from_utf16(...).ok()?`). Owner #8 |
| #8 B9 | Defer (post-merge simplification). The TypeScript copy of the wrapper is deleted now under #11 B23 |
