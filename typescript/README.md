# `xflock` (TypeScript)

Zero-dependency, `flock`-free advisory directory mutex for Node.js, wire-compatible
with the Python and Rust `xflock` implementations on **Linux and macOS** across
local disks (also in VMs and containers), Windows and Linux SMB, FAT/exFAT, and
default-option NFSv3/v4 (macOS SMB `smbfs` is unsupported; see
[Platform and Implementation Notes](#platform-and-implementation-notes) for pure-Node
limits on Windows).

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
import {
  XfLockError,
  acquireXflock,
  inspectXflock,
  isValidLockName,
  withXflock,
  withXflockSync,
} from "xflock";

// Check a lock filename before use:
if (!isValidLockName("example.lock")) {
  throw new Error("invalid lock name");
}

// Async scoped lock (recommended for event-loop applications; supports AbortSignal):
await withXflock(
  "state/example.lock",
  { timeoutMs: 15_000, makeParents: true },
  async (held) => {
    if (held.released) {
      throw new Error("lock already released");
    }
    const info = await inspectXflock("state/example.lock");
    if (info.status !== "locked") {
      throw new Error(`unexpected lock status: ${info.status}`);
    }
    const raw = fs.existsSync("state/counter.json")
      ? fs.readFileSync("state/counter.json", "utf8")
      : '{"count":0}';
    const data = JSON.parse(raw) as { count: number };
    data.count += 1;
    fs.writeFileSync("state/counter.json", JSON.stringify(data), "utf8");
  },
);

// Synchronous scoped lock:
withXflockSync("state/example.lock", { timeoutMs: 15_000 }, () => {
  // Exclusive critical section.
});

// Split acquire/release with a bound XfLock handle (supports AbortSignal and Disposable):
const controller = new AbortController();
try {
  const lock = await acquireXflock("state/example.lock", {
    timeoutMs: 15_000,
    reclaimDead: false,
    signal: controller.signal,
  });
  try {
    // Exclusive critical section.
  } finally {
    await lock.release();
  }
} catch (err) {
  if (err instanceof XfLockError) {
    console.error(`Lock failure on ${err.lockPath}: ${err.message}`);
  }
  throw err;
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

The last component of a lock path is its name: up to 128 ASCII letters, digits, `_`, `-`,
and `.`, not starting with `-`, not ending with `.`, and not a Windows device name such as
`NUL`.

## Public API

Top-level `xflock` exports:

- **Async scoped lock:** `withXflock(lockPath, fn)` and
  `withXflock(lockPath, options, fn)` (accepts `onForeignEntries`)
- **Sync scoped lock:** `withXflockSync(lockPath, fn)` and
  `withXflockSync(lockPath, options, fn)` (accepts `onForeignEntries`)
- **Split acquire:** `acquireXflock(lockPath, options?)` and
  `acquireXflockSync(lockPath, options?)`
- **Operator release:** `releaseXflock(lockPath, { token })` and
  `releaseXflockSync(lockPath, { token })`
- **Offline cleanup:** `cleanXflock(lockPath)` and `cleanXflockSync(lockPath)` (removes an
  idle `f02` container only when `.xflock-f02` is its sole entry)
- **Read-only inspection:** `inspectXflock(lockPath)` and `inspectXflockSync(lockPath)`
  (never creates containers, modifies timestamps, or reclaims)
- **Lock-name validation:** `isValidLockName(name)`
- **Handle:** `XfLock` (`lockPath`, `token`, `released`, `isAcquiringProcess()`,
  `assertOwned()`, `assertOwnedSync()`, `release(options?)`,
  `releaseSync(options?)`, `Symbol.dispose`, `Symbol.asyncDispose`)
- **Errors:** `XfLockError` (`lockPath`) base class, plus
  `LockTimeoutError` (`lockPath`, `holderToken`, `holderState`, `holderOwner`),
  `LockLostError` (`lockPath`, `token`),
  `ForeignEntriesLeftoverError` (`lockPath`, `token`, `entries`),
  `LockWrongProcessError` (`lockPath`, `token`, `ownerPid`, `currentPid`), and
  `InvalidLockContainerError` (`lockPath`, `reason`, `recordToken`, `entries`).
  `ForeignEntriesLeftoverError` means that the lock is released, but that nobody can
  acquire it until you remove the listed entries, which `xflock` did not create.
- **Types and constants:** `LockOptions`, `WithLockOptions`, `HandleReleaseOptions`,
  `ReleaseOptions`, `LockInfo`, `LockOwner`, `LockStatus`, `LockOwnerLiveness`,
  `LockInvalidReason`, `ContainerInvalidReason`, `LockHolderState`,
  `DEFAULT_LOCK_TIMEOUT_MS`, `DEFAULT_LOCK_POLL_INTERVAL_MS`, `LOCK_OWNER_FILE_PREFIX`

### Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `timeoutMs` | `number \| null` | `30_000` | Maximum wait time in milliseconds before `LockTimeoutError`, `0` for try-lock, or `null` to wait indefinitely (async API honors `signal`; sync API blocks the JS thread via `Atomics.wait`, so external timers/`AbortSignal.timeout()` cannot fire during waits). |
| `pollIntervalMs` | `number` | `50` | Mean polling interval in milliseconds (jittered 0.5x to 1.5x; use `250`–`1000` for long-wait NFS locks). |
| `reclaimDead` | `boolean` | `true` | Automatically reclaim proven-dead local holders under Rule 6 (not on a Linux SMB mount). |
| `makeParents` | `boolean` | `false` | Create missing parent directories before staging. |
| `fsync` | `boolean` | `true` | Flush staged owner file and directory before atomic commit rename. |
| `private` | `boolean` | `false` | Create newly created directories (`0o700`) and protocol files (`0o600`) with owner-only POSIX modes (no-op on Windows; never `chmod`s existing dirs). |
| `signal` | `AbortSignal` | `undefined` | Cancel waiting cleanly, removing staged files without touching any active holder. |
| `onContention` | `(info: LockInfo) => void` | `undefined` | Invoked at most once with a `LockInfo` snapshot right before the first contention sleep (never on immediate acquire, immediate reclaim, or `timeoutMs: 0`). |
| `onForeignEntries` | `(err: ForeignEntriesLeftoverError) => void` | `undefined` | Optional handler on `withXflock`, `withXflockSync`, `XfLock.release`, and `XfLock.releaseSync` invoked instead of throwing when foreign entries remain after owner retirement. |

## Platform and Implementation Notes

- **Pure Node.js with zero native addons:** Runs out of the box without binary downloads or
  install scripts. Conforms fully to the `xflock` specification on **Linux and macOS**, and
  passes the same vectors, scenarios, and fault tests as the Python and Rust packages there.
- **What blocks the thread:** The synchronous API blocks the JS thread with `Atomics.wait`
  until it returns, so external timers and `AbortSignal.timeout()` cannot fire during
  contention waits (`acquireXflockSync` / `withXflockSync` with `timeoutMs: null` cannot be
  cancelled externally via `signal`, though a synchronous `abort()` inside `onContention`
  is checked; use the async API for externally cancellable indefinite waits).
  The asynchronous API yields to the event loop between polls, also when `pollIntervalMs`
  is `0`, but each file-system call runs synchronously.
  On macOS and Windows, it also reads the identity of a process or machine from system
  utilities such as `ps` and `reg.exe`. Each of them blocks the thread while it runs, for
  up to 5 seconds if it stalls.
- **Pre-publish ownership check (`assertOwned()` / `assertOwnedSync()`):** Performs a
  point-in-time server-validated ownership check (not a storage-enforced fencing token).
  Because Node.js `fs.futimesSync`/`fs.lutimesSync` pass explicit timestamps rather than
  `NULL` (`UTIME_NOW`), POSIX requires `euid == st_uid` for the timestamp write. On
  verified local filesystems (such as local `vfat`/`exfat`), non-owner `EPERM` still
  verifies `(dev, ino)` identity; on remote or unverified mounts (such as NFS `all_squash`
  or Linux SMB `uid=0`), `assertOwned()` / `assertOwnedSync()` fails closed by propagating
  `EPERM` rather than confirming ownership without a server `SETATTR` (use Python or Rust
  when server-validated ownership checks are needed on UID-squashed remote mounts).
- **Aborts:** An abort ends the wait and removes the staged files.
  If the lock was acquired before the abort took effect, you get the lock as if there was no
  abort, so release it as usual.
- **Limited on Windows (no Win32 FFI in pure Node.js):** Core mutual exclusion works on
  Windows, because `MoveFileExW` never replaces an existing non-empty directory. However,
  Node.js has no built-in Win32 FFI (unlike Python’s `ctypes` or Rust’s `windows-sys`) and
  this package ships zero native addons, so four Win32-only guarantees do not apply on
  Windows:
  - `holderState` is never `"running"` or `"dead"` (both on timeout and in `inspectXflock`),
    and a lock whose holder died is never reclaimed automatically (Node lacks `OpenProcess`
    and `GetProcessTimes`, and `XF-LIV-06` forbids `kill(pid, 0)` on Windows). Release it
    with `releaseXflock`, or let a Python or Rust process reclaim it.
  - Two concurrent `releaseXflock` calls for one token in different processes can both
    return `true` (libuv’s `fs.renameSync` opens with `FILE_SHARE_DELETE`).
  - A file or link at the lock path is refused, but the check and the rename are two steps
    (libuv hardcodes `MOVEFILE_REPLACE_EXISTING`); a file or link created by another program
    between them can be replaced by the lock.
  - Reparse points that Node.js does not report as symbolic links are not detected, and
    owner records are not opened with `FILE_FLAG_OPEN_REPARSE_POINT`.
  - Each acquire runs `reg.exe` once to read the machine ID.

  Use the Python or Rust package where you need full conformance on Windows.
  See
  [conformance/fs-policy-matrix.md](https://github.com/jlevy/xflock/blob/main/conformance/fs-policy-matrix.md)
  for the exact syscall differences per system.
- **Idle container stays on disk:** `<lock>/` (containing the immutable 0-byte
  `.xflock-f02` marker) stays on disk when unlocked so the parent directory stays quiet
  after first use. Use a fixed set of distinct lock names rather than a new name per job,
  and remove an idle container offline with `cleanXflock()` / `cleanXflockSync()` when no
  process uses the lock.
- **Unsupported filesystems:** FUSE mounts (`gcsfuse`, `s3fs`, `sshfs`, `fuse-overlayfs`,
  macOS and Windows FUSE), closed or unverified host-to-VM/container folder shares
  (including `virtiofs`), `9p` (`v9fs`, including WSL2 `/mnt/c`), macOS SMB (`smbfs`), NFS
  `soft`/`softerr` mounts and `async` exports, and object-store NFS/SMB gateways are
  unsupported. On Linux, acquisition refuses `FUSE_SUPER_MAGIC` mounts (including
  `virtiofs`) with `ENOTSUP` as a best-effort guardrail; other platforms and unsupported
  mount types are not refused automatically. Local block-device disks and named volumes
  inside VMs and containers are supported; see
  [Supported, Planned, and Unsupported Filesystems](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#supported-planned-and-unsupported-filesystems).
- **Linux 7.0+ NFSv4.1/v4.2 `SIGKILL` directory-delegation stalls
  ([#31](https://github.com/jlevy/xflock/issues/31)):** An upstream Linux 7.0+ client bug
  can stall conflicting mutations on NFSv4.1/v4.2 mounts with default
  `directory_delegations=Y` for ~90–120 s when a contender is `SIGKILL`ed mid-RPC (which
  blocks the Node.js event loop while synchronous `node:fs` calls wait; `overlaps=0`; does
  not affect NFSv3, Linux `< 7.0`, non-Linux clients, local disks, or normal exits). Set
  `nfsv4.directory_delegations=N` before mounting on affected Linux clients.
- **Linux SMB mounts:** The lock of a crashed holder stays held, and a timeout
  does not name the holder (`XF-INS-05`). An operator finds the token and releases the lock
  with `releaseXflock`; see
  [Operator Recovery](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#operator-recovery).
- **Paths on Windows:** A path relative to a drive (`C:name`, `\name`) or on a drive that is
  not a letter from A to Z (`1:\name`) is refused.
- **Paths that are not UTF-8:** Node.js has only text for paths, so you cannot lock a path
  below a directory whose name is not valid UTF-8. A relative lock path is refused if the
  working directory has such a name, and so is a path with an unpaired surrogate.
- **Stage pruning uses filesystem time:** When expired candidates exist inside `<lock>/`,
  pruning lazily probes the filesystem’s server clock via an ephemeral `retire-<id>.json`
  file (`probeFsNowGen`), avoiding client-clock `lutimesSync` skew sensitivity on NFS and
  SMB.
- **Terminated workers:** If you terminate a worker thread that holds a lock, the lock stays
  held until the process exits, unless `releaseXflock` releases it by its token.

## References

For design rationale, operational boundaries, normative wire rules, and port notes, see
the [xflock repository](https://github.com/jlevy/xflock),
[lock reference](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md),
[design guide](https://github.com/jlevy/xflock/blob/main/docs/xflock-design.md),
[wire specification](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md), and
[implementation notes](https://github.com/jlevy/xflock/blob/main/docs/xflock-notes.md#implementing-xflock-in-typescript).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
