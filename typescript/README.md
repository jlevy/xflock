# `xflock` (TypeScript)

Zero-dependency, cross-platform, `flock`-free advisory directory mutex for Node.js,
wire-compatible with the Python and Rust `xflock/v1.0` implementations across local
disks, VM and container volumes, SMB, FAT/exFAT, and default-option NFSv3/v4.

## Installation

```shell
pnpm add xflock
# or:
npm install xflock
```

Requires Node.js 20 or newer. Zero runtime dependencies (Node.js built-ins only).

## Usage

```ts
import fs from "node:fs";
import { acquireXflock, withXflock, withXflockSync } from "xflock";

// Async scoped lock (recommended for event-loop applications; supports AbortSignal):
await withXflock(
  "state/index.lock",
  { timeoutMs: 15_000, makeParents: true },
  async (held) => {
    if (held.released) {
      throw new Error("lock already released");
    }
    const raw = fs.existsSync("state/index.json")
      ? fs.readFileSync("state/index.json", "utf8")
      : '{"count":0}';
    const data = JSON.parse(raw) as { count: number };
    data.count += 1;
    fs.writeFileSync("state/index.json", JSON.stringify(data), "utf8");
  },
);

// Synchronous scoped lock:
withXflockSync("state/index.lock", { timeoutMs: 15_000 }, () => {
  // Exclusive critical section.
});

// Split acquire/release with a bound XfLock handle (supports AbortSignal and Disposable):
const controller = new AbortController();
const lock = await acquireXflock("state/index.lock", {
  timeoutMs: 15_000,
  reclaimDead: false,
  signal: controller.signal,
});
try {
  // Exclusive critical section.
} finally {
  await lock.release();
}
```

`XfLock` also implements `Symbol.asyncDispose` and `Symbol.dispose` for TypeScript
`await using` and `using` declarations.

## Public API

Top-level `xflock` exports:

- **Async scoped lock:** `withXflock(lockPath, fn)` and
  `withXflock(lockPath, options, fn)`
- **Sync scoped lock:** `withXflockSync(lockPath, fn)` and
  `withXflockSync(lockPath, options, fn)`
- **Split acquire:** `acquireXflock(lockPath, options?)` and
  `acquireXflockSync(lockPath, options?)`
- **Operator release:** `releaseXflock(lockPath, { token })` and
  `releaseXflockSync(lockPath, { token })`
- **Handle:** `XfLock` (`lockPath`, `token`, `released`, `release()`, `releaseSync()`,
  `Symbol.dispose`, `Symbol.asyncDispose`)
- **Errors:** `LockTimeoutError` (`lockPath`, `holderToken`, `holderState`) and
  `LockLostError` (`lockPath`, `token`)
- **Types and constants:** `LockOptions`, `ReleaseOptions`, `LockHolderState`,
  `DEFAULT_LOCK_TIMEOUT_MS`, `DEFAULT_LOCK_POLL_INTERVAL_MS`, `LOCK_FORMAT_VERSION`,
  `LOCK_OWNER_FILE_PREFIX`, `VERSION`

### Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `timeoutMs` | `number` | `30_000` | Maximum wait time in milliseconds before `LockTimeoutError`. |
| `pollIntervalMs` | `number` | `50` | Mean polling interval in milliseconds (jittered 0.5x to 1.5x). |
| `reclaimDead` | `boolean` | `true` | Automatically reclaim proven-dead local holders under Rule 6. |
| `makeParents` | `boolean` | `false` | Create missing parent directories before staging. |
| `fsync` | `boolean` | `true` | Flush staged owner file and directory before atomic commit rename. |
| `signal` | `AbortSignal` | `undefined` | Cancel waiting cleanly, removing staged files without touching any active holder. |

## Platform and Implementation Notes

- **Pure Node.js with zero native addons:** Runs out of the box on Linux, macOS, and
  Windows without binary downloads or install scripts (`ignoreScripts: true`).
- **Strict RFC 8259 `bigint` JSON parser:** Owner records decode `start_ticks` as exact
  64-bit unsigned `bigint` values above `Number.MAX_SAFE_INTEGER`, rejecting floats and
  non-JSON literals (`NaN`, `Infinity`).
- **Non-blocking async contention:** `acquireXflock` executes short single-attempt steps
  and sleeps on non-blocking `setTimeout` timers wired to `AbortSignal`, avoiding
  libuv thread-pool starvation.
- **Fail-closed Windows boundaries:** Pure Node.js cannot call Win32 `OpenProcess`,
  `GetProcessTimes`, `GetVolumeInformationW`, or non-`FILE_SHARE_DELETE`
  `SetFileInformationByHandle(FileRenameInfo)`. On Windows, liveness probes fail closed
  to `"unknown"` rather than risking false reclamation, and `fs.renameSync` uses
  libuv `MoveFileExW` (so concurrent cross-process `releaseXflock` races for the same
  token on Windows NTFS cannot guarantee single-winner exclusivity without an optional
  native Layer 1 backend), while atomic directory locking and normal release remain
  active. See [conformance/fs-policy-matrix.md](../conformance/fs-policy-matrix.md) for
  the exact per-OS capability matrix.

## References

For design rationale, operational boundaries, normative wire rules, and port notes, see
the [xflock repository](https://github.com/jlevy/xflock),
[lock reference](../docs/xflock-reference.md),
[wire specification](../docs/xflock-spec.md), and
[implementation notes](../docs/xflock-notes.md#implementing-xflockv10-in-typescript).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
