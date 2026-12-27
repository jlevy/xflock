---
type: is
id: is-01maphkmrfwn5ymmysgf8hfx0k
title: "Design: TypeScript probes and the FsOps seam"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:00.527Z
updated_at: 2026-12-27T16:39:28.935Z
closed_at: 2026-12-27T16:39:28.935Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 6. TypeScript probes

Findings: #11 B7, B8, B13, B27. Owner #11 for everything here; the matrix and README wording goes in #13.

### Rules

1. **Nothing below the test seam draws a conclusion.** `FsOps` returns raw facts only: a file's bytes, a link target, the error of `kill(pid, 0)`, a subprocess's text. Every step that turns facts into "alive", "dead", "local file system" or "this boot" is a function above the seam that takes `ops`.
2. **Host name and machine ID are read on every use, on every platform. No cache, for a success or for a failure.** This keeps the sentence in `docs/xflock-reference.md:490-492` true as written ("read live on each acquire/reclaim probe (never cached for the process lifetime)"), so no deviation needs documenting.
3. What may be cached, per `RuntimeOps` object and never in a module variable: the boot ID and the process identity (already in `IDENTITY_CACHE`, `liveness.ts:62`) and `CLK_TCK`. They are fixed for the life of the process and are not host identity.
4. No subprocess is started for a probe whose answer cannot change the outcome.

### 6.1 Seam move (B27): what is done now

Now, in #11:

- Remove from `FsOps` (`fs.ts:136-177`): `isVerifiedLocalFilesystem`, `platformMachineId`, `localBootId`, `getCurrentBootTimeUtc`, `linuxClkTck`, `platformPidInfo`, `killZero`.
- Add raw members: `kill0(pid): void` (throws the errno error of `process.kill(pid, 0)`), `execText(exe, args, env?): string | null` (today's `readExecText`, `fs.ts:371`), `uptimeS(): number`, `statIdentity(path): string` (section 5.3).
- The bodies move unchanged into `liveness.ts` as functions that take `ops`: the members at `fs.ts:760-888` and their helpers (`macosReadPlatformMachineId` `:388`, `macosReadBootId` `:410`, `macosReadBootTimeUtc` `:422`, `macosIsVerifiedLocalFs` `:439`, `macosProbePidInfo` `:502`, `windowsReadMachineId` `:541`, `readLinuxClkTck` `:573`, `defaultLinuxMountFstype` `:590`). They read through `ops.fs.readFileBytes`, `open`/`read`/`close`, `readlink`, `lstat`/`stat`, `statfsMagic`, `execText`, `kill0`, `uptimeS` and `ops.clock.nowMs`. The wrappers at `liveness.ts:92-108` and `isVerifiedLocalFilesystem(ops, path)` at `fs.ts:1077` become the implementations.
- The parsers of command output (`ioreg`, `sysctl kern.boottime`, `ps`, `reg query`, and what `macosIsVerifiedLocalFs` runs) become pure exported functions, each with one fixture test of sample output.
- Module variables go: `cachedWindowsMachineId` is deleted (rule 2); `cachedLinuxClkTck` and the closure variable `cachedBootId` (`fs.ts:644`) move to the per-`ops` cache.
- `tests/fault_helpers.ts`, `createFaultRuntime` (`:112`; fakes at `:227-242`): the seven whole-probe fakes are replaced by raw facts built from the same config fields (`host`, `machineIdBytes`, `bootId`, `bootTimeUtc`, `pid`, `clkTck`, `verifiedLocal`, `linuxSmb`, `procfsOwn`). Linux: bytes for `/etc/machine-id`, `/proc/sys/kernel/random/boot_id`, `/proc/self/mountinfo`, `/proc/stat` and `/proc/<pid>/stat`, plus `kill0` and `statfsMagic`. Darwin and win32: canned `execText` output. The 19 other uses (`fault_handlers_core.ts` 9, `xflock.test.ts` 8, `async_and_properties.test.ts` 2) inject an errno or file content instead of a conclusion.
- One guard test pins the seam: the sorted member names of `createDefaultFsOps()` equal a literal list, with a comment that states rule 1. Adding a member that returns a conclusion then needs an edit to that list.

Deferred to a post-merge bead: removing the optional hooks (`readRegularFile?`, `flushFileBuffers?`, `listxattr?`), coverage thresholds for `fs.ts` and `liveness.ts`, splitting `FsOps` into narrower interfaces.

Why now: it is the only change that closes #11 B2 structurally (no member is left that a test could replace with a conclusion), it is the direct fix for B7 (the second copy disappears), it removes the blind spot behind B13, and it is cheapest before the first publish, while the same handlers are already being edited for sections 1 and 5. Risk: medium, it moves code at the OS boundary. Mitigation: bodies move unchanged; the macOS and Windows CI legs run the unit suite; the hidepid scenario (section 7) and Tier 2 run the real composition on Linux. If the move proves larger than expected, the fallback is to keep the member names but have each default implementation call the new `liveness.ts` function, and delete the members in a follow-up; the tests of section 7 work either way because they call the `liveness.ts` functions with raw fakes.

### 6.2 Boot-ID guard (B7)

`localBootId(ops)` reads `/proc/sys/kernel/random/boot_id` through `ops.fs.readFileBytes` and returns it only when `linuxBootIdIsAuthentic(ops)` (`liveness.ts:70-87`) accepts it. `defaultLinuxBootId` (`fs.ts:625-640`) is deleted. The catalog fault `linux-boot-id-bind-mount-rejected` then runs the production path. Add to its handler: with a mountinfo row that covers the boot-ID file, `buildOwnerIdentity(ops).boot_id` is not the forged UUID. The review's mutant (a bare file read) fails that.

### 6.3 Subprocess load on macOS (B8)

- In the wait loop only (`locking.ts`, the reclaim probe at `:2979-2983`), when `ops.fs.platform === "darwin"`: probe at once when the holder token differs from the last probed token; otherwise probe at most once per 1000 ms of `ops.clock.monotonicMs()` and treat a skipped probe as "not dead". Two fields on the acquire state: the last probed token and its time. The verdict at timeout (`judgeHolderAtTimeout`, `:1705`) always probes; it runs once per acquire.
- Skipping a probe can only delay a reclaim, by less than one second. It never makes a holder look dead.
- Linux is not throttled: its probes are file reads, and a throttle would only slow reclaim.
- Docs (#13 for README and changelog wording): replace "non-blocking" by a statement of what blocks: the synchronous API blocks the thread; the asynchronous API yields between polls, but each file-system call and, on macOS and Windows, each identity subprocess (up to 5 s on a stall) runs synchronously.
- Test: darwin fault runtime with a counting `execText`: one waiter, 3 s of virtual time at 50 ms polls against a live holder, at most 4 probe rounds; a second holder token appearing mid-wait is probed in the same poll.
- Risk: a macOS interop or stress run that kills a holder while a TypeScript waiter is already waiting sees the reclaim up to 1 s later. Their timeouts are seconds, and this is only testable on macOS CI.

### 6.4 Windows machine ID (B13)

- `cachedWindowsMachineId` (`fs.ts:538-569`) is deleted. `reg.exe` runs once per `buildOwnerIdentity` (`locking.ts:1136`), that is once per acquire. A failed lookup affects that one record (`machine_id: null`, which peers answer with `unknown`), and the next acquire tries again.
- `probeOwnerLiveness` (`liveness.ts:345`) returns `null` first thing when `ops.fs.platform === "win32"`. Pure Node can never prove death there: `platformPidInfo` returns `null` (matrix row 19) and the local file-system check is `false` (row 10), so the result is already never `false`. Returning early changes no outcome and removes the `reg.exe` run from every poll (rule 4).
- Matrix row 16, TypeScript cell (#13): drop "cached"; say "read once per acquire; liveness probes on Windows never start a subprocess".
- Test: win32 fault runtime with a counting `execText`: two acquires give two `reg.exe` runs; a waiter that polls 20 times against a held lock adds none; a first run that returns `null` is followed by a real ID on the second acquire.
