# `xflock` (TypeScript)

Zero-dependency, `flock`-free advisory directory mutex for Node.js, wire-compatible
with the Python and Rust `xflock/v1.0` implementations on **Linux and macOS** across
local disks, VM and container volumes, SMB, FAT/exFAT, and default-option NFSv3/v4
(see [Platform and Implementation Notes](#platform-and-implementation-notes) for the
current Windows pure-Node boundary).

## Installation

There is no published release yet.
Until the first release, build the package from a checkout of this repository, which
needs [pnpm](https://pnpm.io/installation):

```shell
git clone https://github.com/jlevy/xflock.git
cd xflock/typescript
pnpm install --frozen-lockfile
pnpm run build
pnpm pack
```

This writes `xflock-0.1.0.tgz`. Install that file in your project:

```shell
pnpm add /path/to/xflock/typescript/xflock-0.1.0.tgz
# or:
npm install /path/to/xflock/typescript/xflock-0.1.0.tgz
```

<!-- Restore `pnpm add xflock` and `npm install xflock` here with the first release
(xf-01ll). -->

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

Every scoped form (`withXflock`, `withXflockSync`, `await using`, and `using`) throws
`LockLostError` at the end of the scope if the lock was no longer held.
If the release fails, the error names the lock path, the token, and the `releaseXflock`
call that releases it.
If the body of `withXflock` or `withXflockSync` throws too, you get its error, with a note
about the release at the end of its message.
A value that cannot carry the note, such as a string or a frozen error, becomes the `cause`
of the release error, and you get that one instead.
The same holds for the error or the abort reason of an acquisition that could not remove
its own record from the lock.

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
- **Errors:** `LockTimeoutError` (`lockPath`, `holderToken`, `holderState`),
  `LockLostError` (`lockPath`, `token`), and `ForeignEntriesLeftoverError` (`lockPath`,
  `entries`).
  The last one means that the lock is released, but that nobody can acquire it until you
  remove the listed entries, which `xflock` did not create.
- **Types and constants:** `LockOptions`, `ReleaseOptions`, `LockHolderState`,
  `DEFAULT_LOCK_TIMEOUT_MS`, `DEFAULT_LOCK_POLL_INTERVAL_MS`, `LOCK_FORMAT_VERSION`,
  `LOCK_OWNER_FILE_PREFIX`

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

- **Pure Node.js with zero native addons (full `xflock/v1.0` conformance on Linux and
  macOS):** Runs out of the box without binary downloads or install scripts
  (`ignoreScripts: true`). Full `xflock/v1.0` conformance (Tier 1 vectors, Tier 2
  scenarios, Tier 3 fault matrix, and 3-way cross-language parity/interoperability) is
  supported and verified on **Linux and macOS**.
- **Strict RFC 8259 `bigint` JSON parser:** Owner records decode `start_ticks` as exact
  64-bit unsigned `bigint` values above `Number.MAX_SAFE_INTEGER`, rejecting floats and
  non-JSON literals (`NaN`, `Infinity`), and enforce the shared 64 KiB / 128-depth
  reader budget.
- **Non-blocking async contention:** `acquireXflock` executes short single-attempt steps
  and yields on non-blocking `setTimeout` timers wired to `AbortSignal` (including a
  macrotask event-loop turn when `pollIntervalMs` is `0`), avoiding libuv thread-pool
  starvation.
- **Windows support is currently limited (non-full-v1):** Pure Node.js cannot call Win32
  `CreateFileW` without `FILE_SHARE_DELETE` plus `SetFileInformationByHandle(FileRenameInfo)`,
  inspect non-symlink reparse tags (such as NTFS junctions or `AppExecLink`), open owner
  records through a no-follow Win32 handle, or call `OpenProcess` / `GetProcessTimes` /
  `GetVolumeInformationW`. Consequently, on Windows:
  - liveness probes fail closed to `"unknown"` (never risking false reclamation);
  - `fs.renameSync` uses libuv `MoveFileExW`, so concurrent cross-process
    `releaseXflock` races for the same token on NTFS cannot guarantee single-winner
    exclusivity; and
  - non-symlink reparse points and no-follow handle verification are not available.
  These are limits of this pure-Node package.
  If Windows users come to need reclaim or single-winner release, that will be a separate
  native package. Basic single-process lock/release and packaging smoke tests run on Windows.
  Use the Python or Rust `xflock` package when full Windows v1 conformance is required.
  See
  [conformance/fs-policy-matrix.md](https://github.com/jlevy/xflock/blob/main/conformance/fs-policy-matrix.md)
  for the exact per-OS capability matrix.
- **Clocks on network file systems:** On a network file system, keep the clock of the client
  within 300 seconds of the clock of the server.
  Otherwise clients remove each other’s staged directories too early.
  Waiting then takes longer, but the lock stays exclusive.
- **Terminated workers:** If you terminate a worker thread that holds a lock, the lock stays
  held until the process exits, unless `releaseXflock` releases it by its token.

## References

For design rationale, operational boundaries, normative wire rules, and port notes, see
the [xflock repository](https://github.com/jlevy/xflock),
[lock reference](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md),
[wire specification](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md), and
[implementation notes](https://github.com/jlevy/xflock/blob/main/docs/xflock-notes.md#implementing-xflockv10-in-typescript).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
