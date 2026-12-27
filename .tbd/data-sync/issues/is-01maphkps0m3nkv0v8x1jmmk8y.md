---
type: is
id: is-01maphkps0m3nkv0v8x1jmmk8y
title: "Design: remaining findings on #11"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:02.592Z
updated_at: 2026-12-27T16:39:28.990Z
closed_at: 2026-12-27T16:39:28.990Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 11.3 Remaining findings on #11

### Aborts during rollback and cleanup (#11 B4, B10). Owner #11

Rule: an abort is delivered to an acquisition at most once, and never while it is cleaning up. An acquisition that ends by returning a lock always hands that lock to the caller.

Changes in `typescript/src/locking.ts`:

- `SleepEffect` gets `readonly uninterruptible?: true`. A helper `uninterruptible(inner)` re-yields every effect of `inner` with the flag set. It wraps the three cleanup calls: `rollbackFailedAcquireGen` in the `catch` of `acquireXflockGen`, `removeFlatDirGen` in its `finally`, and `removeFlatDirGen` in the `catch` of `prepareStageDirGen` (the last two are the bare `catch {}` blocks of #11 B10).
- Both of those bare `catch {}` blocks call `rethrowIfNonFsError(err)` first (the #11 B10 fix as suggested).
- `runSync` and `runAsync` are rewritten around one rule set; `abortGenSync` and `abortGenAsync` go:
  1. An effect is interruptible when it is not flagged, a signal was given, and no abort has been injected yet.
  2. For an interruptible effect: if the signal is already aborted, throw `new GeneratorAbort(reason)` into the generator, once; otherwise sleep with the signal, and if that sleep rejects, throw `new GeneratorAbort(sleepError)` into the generator, once.
  3. Every other effect is slept without the signal, and the generator is then resumed normally.
  4. Every `gen.next()` and `gen.throw()` is wrapped so that an escaping `GeneratorAbort` is replaced by its `reason`. The private class can no longer reach a caller.
  5. When the generator returns a value, the runner returns it, also after an abort was injected. Today `abortGen*` throws the abort reason and drops the value, which is how a completed acquisition is lost in #11 B10. An abort that loses the race against completion already resolves with the lock today (`step.done` is checked without looking at the signal), so this is the existing meaning of a resolved promise.
- The public entry points keep `throwIfAborted(options?.signal)` before the generator starts.

Tests (`typescript/tests/async_and_properties.test.ts`):

- The #11 B4 repro, async and sync: the publish rename takes effect but throws `EIO`, the first retire rename throws `EIO`, the abort fires during the rollback's retry sleep. Expect: the call fails with the `EIO` error (an `Error` with `code === "EIO"`), no `owner-*.json` remains, the lock directory is gone, and a second acquire succeeds at once.
- The #11 B10 repro on the win32 fault runtime: owner create fails as "stage vanished", the stage `rmdir` meets a sharing violation, the abort fires during that retry sleep. Expect: the call fails with the abort reason and nothing is held (no lock directory, no `stage-*`).
- Two runner tests with toy generators: one lets `GeneratorAbort` escape and the caller sees the reason itself; one swallows the abort and returns a value, and the caller gets the value.

The sentence in `docs/xflock-notes.md` that #13 B4 quotes ("bounded rollback cleanup finishes ... never stranding") is then true and stays.

### Table

| Finding | Decision |
| --- | --- |
| #11 B1 | Implement: section 5.1. Owner #11; scenario and capability #9 |
| #11 B2 | Implement: sections 6.1 and 7.3. Owner #11 |
| #11 B3 | Implement by refusing: section 5.3. Owner #11 |
| #11 B4 | Implement as suggested, with the runner rules above. Owner #11 |
| #11 B5 | Implement differently: a port of CPython's `ntpath.splitroot`, not Node's `path.win32` (which mis-parses `\\?\UNC\`): section 5.2. Owner #11; `_anchor_lock_path` #8; vectors #9 |
| #11 B6 | Implement: section 1. Owner #11 |
| #11 B7 | Implement: section 6.2. Owner #11 |
| #11 B8 | Implement: section 6.3. Owner #11; wording #13 |
| #11 B9 | Implement: section 7.3. Owner #11 |
| #11 B10 | Implement as suggested, with B4 above. The suggested "release a lock if the generator completes with one" is replaced by rule 5: the lock is returned, not released, because a release that fails there would strand it. Owner #11 |
| #11 B11 | Implement: section 2. Owner #11 |
| #11 B12 | Document now, defer the code. One sentence in `typescript/README.md` (#11) and beside matrix row 11 (#13): on a network file system a TypeScript client's clock must be within the 300 s retention of the server's, or stage directories are pruned early (waiters restage; no safety effect). Deferred to a bead: take the prune anchor from `probeFsNowGen` instead of the lock directory's client-stamped time, and stop stamping client times. It changes the operation sequence of every prune test for a defect that costs churn only |
| #11 B13 | Implement differently: no cache at all, and no subprocess in Windows liveness probes: section 6.4. Owner #11 |
| #11 B14 | Implement with a 15-digit limit instead of 19: section 12. Spec and Python #8, vectors #9, TypeScript #11, Rust #12 |
| #11 B15 | Now only the Python overflow: section 12. The rest is deferred, in the opposite direction from the suggestion |
| #11 B16 | Implement as suggested: `liveness.ts:localHost` returns `UNKNOWN_HOST_FALLBACK` when `os.hostname()` contains U+FFFD, so the written record and the scope comparison both use `"(none)"`, as in Python and Rust. Test through the seam with `hostname: () => "caf\ufffd-a"`. Owner #11 |
| #11 B17 | Implement as suggested: `fs.statfsSync(p, { bigint: true })` and `Number(BigInt.asUintN(32, sf.type))` in the `statfsMagic` member, with the conversion as a small exported helper tested with `0xFF534D42n` and its sign-extended 64-bit form. Owner #11 |
| #11 B18 | Implement: two tests that run only on darwin, in the macOS CI leg. (1) `/bin/ps -p <own pid> -o state=,lstart=` run with `TZ=UTC` and with `TZ=Pacific/Honolulu`, both parsed by the production parser: the results differ by exactly 36000 s, and the `TZ=UTC` result is within 2 s of `Date.now() / 1000 - process.uptime()`. (2) A zombie made with `sh -c '(exit 0) & pid=$!; sleep 0.3; ps -p $pid -o state=,lstart=; wait'`: the parser reports it dead. Why (1) is a safety condition: section 10, condition 3. Owner #11 |
| #11 B19 | Item 1: implement differently. `fs.ts:isErrnoError` is true only when `getErrnoCode` returns a name matching `^E[A-Z0-9]+$`, or `UNKNOWN`, or libuv's text for an errno it cannot name (`^Unknown system error -?\d+$`), or when the error has a numeric `winerror`. Requiring a numeric `errno` is not possible: `makeErrnoError` and every synthesized error carry only `code`. Checked here on Node: a NUL in a path gives `ERR_INVALID_ARG_VALUE` and an aborted `timers/promises` sleep gives `ABORT_ERR`, both with a string `code` and no `errno`, so both count as file-system errors today. Test: `ERR_INVALID_ARG_TYPE`, `ERR_INVALID_ARG_VALUE` and `ABORT_ERR` are not errno errors; `ENOENT`, `UNKNOWN`, `Unknown system error -116` and a mapped `ESTALE` are. Item 2 (`O_PATH`): decline; the constant is architecture-specific and the present code fails closed. Item 3: one README sentence (a terminated worker's lock stays held until the process exits). Owner #11 |
| #11 B20 | Implement as suggested: absolute `https://github.com/jlevy/xflock/blob/main/...` links in `typescript/README.md`, as the other two READMEs have. Owner #11 |
| #11 B21 | Implement differently. Production calls two of the three after the seam move: the `ioreg` reader passes its UUID through `formatMacosMachineId`, and the `mount` check calls `isMacosLocalFs` with the `local` flag and the type it parsed. `isWindowsLocalFs` has no possible caller in pure Node (the Windows check is always `false`); it stays as a vector-only parity function with a comment saying so. Owner #11 |
| #11 B22 | Implement, in #13 (the only layer with all three drivers on Windows). `conformance/parity_classes.py`: a key `"typescript@win32"` in `DECLINED_SCENARIOS`; one helper returns the union of the surface's set and the `<surface>@<sys.platform>` set, used by `run_conformance.py` (where `declined_set` is built) and by `classify_parity_diff`. A scenario may be declined there only when TypeScript's expected result needs a liveness verdict other than `unknown` or a single-winner concurrent release; each id carries its reason in a comment. `ci.yml`: the Windows step runs `run_packaged_suite.py` with `--build-ts-package` too. The list is found on the first Windows CI run. If the run cannot be made green in #13, ask the coordinator before falling back to a documented exclusion |
| #11 B23 | Implement: delete `WIN_RETRY_S` (`fs.ts`), `isExactBootId` and `isEarlierBootOfThisMachine` (`liveness.ts`), `DEFAULT_LOCK_TIMEOUT_S` and `DEFAULT_LOCK_POLL_INTERVAL_S` (`protocol.ts`), after checking again that nothing in `src/` or `tests/` uses them. The check, without a new dependency: a test that every name exported from `src/*.ts` other than `index.ts` occurs in another file under `src/` or `tests/`. Owner #11 |
| #11 B24 | Implement: section 8 (`ts-tests.json` is never created). Owner #11 |
| #11 B25 | Implement: section 8 (compare with the loaded lists; no counts in titles). Owner #11 |
| #11 B26 | Item 1: export `ForeignEntriesLeftoverError` (section 4). Item 2: implement differently, remove the `VERSION` export instead of generating it (section 9). Owner #11 |
| #11 B27 | Implement now, not post-merge: section 6.1. Owner #11 |
