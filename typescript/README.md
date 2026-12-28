# `xflock` (TypeScript)

Zero-dependency, `flock`-free advisory directory mutex for Node.js, wire-compatible
with the Python and Rust `xflock` implementations on **Linux and macOS** across
local disks (also in VMs and containers), SMB, FAT/exFAT, and default-option NFSv3/v4
(see [Platform and Implementation Notes](#platform-and-implementation-notes) for its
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
if (!isValidLockName("index.lock")) {
  throw new Error("invalid lock name");
}

// Async scoped lock (recommended for event-loop applications; supports AbortSignal):
await withXflock(
  "state/index.lock",
  { timeoutMs: 15_000, makeParents: true },
  async (held) => {
    if (held.released) {
      throw new Error("lock already released");
    }
    const info = await inspectXflock("state/index.lock");
    if (info.status !== "locked") {
      throw new Error(`unexpected lock status: ${info.status}`);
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
try {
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
and `.`, not starting with `-`, not ending with `.` or `.locktmp`, and not a Windows device
name such as `NUL`.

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
- **Read-only inspection:** `inspectXflock(lockPath)` and `inspectXflockSync(lockPath)`
  (never creates directories, modifies timestamps, or reclaims)
- **Lock-name validation:** `isValidLockName(name)`
- **Handle:** `XfLock` (`lockPath`, `token`, `released`, `release()`, `releaseSync()`,
  `Symbol.dispose`, `Symbol.asyncDispose`)
- **Errors:** `XfLockError` (`lockPath`) base class, plus
  `LockTimeoutError` (`lockPath`, `holderToken`, `holderState`),
  `LockLostError` (`lockPath`, `token`),
  `ForeignEntriesLeftoverError` (`lockPath`, `token`, `entries`), and
  `LockWrongProcessError` (`lockPath`, `token`, `ownerPid`, `currentPid`).
  `ForeignEntriesLeftoverError` means that the lock is released, but that nobody can
  acquire it until you remove the listed entries, which `xflock` did not create.
- **Types and constants:** `LockOptions`, `ReleaseOptions`, `LockInfo`, `LockOwner`,
  `LockStatus`, `LockOwnerLiveness`, `LockInvalidReason`, `LockHolderState`,
  `DEFAULT_LOCK_TIMEOUT_MS`, `DEFAULT_LOCK_POLL_INTERVAL_MS`, `LOCK_OWNER_FILE_PREFIX`

### Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `timeoutMs` | `number` | `30_000` | Maximum wait time in milliseconds before `LockTimeoutError`. |
| `pollIntervalMs` | `number` | `50` | Mean polling interval in milliseconds (jittered 0.5x to 1.5x). |
| `reclaimDead` | `boolean` | `true` | Automatically reclaim proven-dead local holders under Rule 6 (not on a Linux SMB mount). |
| `makeParents` | `boolean` | `false` | Create missing parent directories before staging. |
| `fsync` | `boolean` | `true` | Flush staged owner file and directory before atomic commit rename. |
| `signal` | `AbortSignal` | `undefined` | Cancel waiting cleanly, removing staged files without touching any active holder. |

## Platform and Implementation Notes

- **Pure Node.js with zero native addons:** Runs out of the box without binary downloads or
  install scripts. Conforms fully to the `xflock` specification on **Linux and macOS**, and
  passes the same vectors, scenarios, and fault tests as the Python and Rust packages there.
- **What blocks the thread:** The synchronous API blocks the thread until it returns.
  The asynchronous API yields to the event loop between polls, also when `pollIntervalMs`
  is `0`, but each file-system call runs synchronously.
  On macOS and Windows, it also reads the identity of a process or machine from system
  utilities such as `ps` and `reg.exe`. Each of them blocks the thread while it runs, for
  up to 5 seconds if it stalls.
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
  - A file or link at `<lock>/held` is refused, but the check and the rename are two steps
    (libuv hardcodes `MOVEFILE_REPLACE_EXISTING`); a file or link created there by another
    program between them can be replaced by the lock.
  - Reparse points that Node.js does not report as symbolic links are not detected, and
    owner records are not opened with `FILE_FLAG_OPEN_REPARSE_POINT`.
  - Each acquire runs `reg.exe` once to read the machine ID.

  Use the Python or Rust package where you need full conformance on Windows.
  See
  [conformance/fs-policy-matrix.md](https://github.com/jlevy/xflock/blob/main/conformance/fs-policy-matrix.md)
  for the exact syscall differences per system.
- **The lock directory stays:** The lock path is a directory that `xflock` makes on first
  use and never removes. While the lock is held, it contains `held/owner-<token>.json`;
  while processes wait for it or release it, it also contains entries named `stage-*`,
  `retire-*`, and `clean-*`, which `xflock` prunes. It ignores other files in it, such as
  `.DS_Store`. Use a fixed set of lock names, not a new one for each job.
  In a directory with the sticky bit that all users can write, such as `/tmp`, an acquire
  refuses with `EPERM` a lock directory that a user made who owns neither that directory nor
  the files of this process. The sticky directory of a group (mode `1770`) is not refused.
- **Locks of xflock 0.2 and earlier:** Those versions keep `owner-<token>.json` directly in
  the lock path. This version cannot share a lock with them: an acquire that finds such a
  record fails at once with an `XfLockError` that says what to do: stop those programs,
  delete that record if it is still there, and upgrade them. `inspectXflock` reports the lock
  as `invalid` with `invalidReason` `"unsupported_format"`. Never delete the lock directory
  itself, as a program of this version may hold the lock by then. Upgrade every program that
  uses a lock together. Those versions also kept entries in `.<name>.locktmp/` next to the
  lock (`<name>.locktmp/` for a name that starts with `.`): this version ignores it, and you
  can delete it afterwards.
- **Unsupported filesystems:** FUSE mounts (`gcsfuse`, `s3fs`, `sshfs`, `fuse-overlayfs`,
  macOS and Windows FUSE), closed or unverified host-to-VM/container folder shares
  (including `virtiofs`), `9p` (`v9fs`, including WSL2 `/mnt/c`), NFS
  `soft`/`softerr` mounts and `async` exports, and object-store NFS/SMB gateways are
  unsupported. On Linux, acquisition refuses `FUSE_SUPER_MAGIC` mounts (including
  `virtiofs`) with `ENOTSUP` as a best-effort guardrail; other platforms and unsupported
  mount types are not refused automatically. Local block-device disks and named volumes
  inside VMs and containers are supported; see
  [Supported, Planned, and Unsupported Filesystems](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#supported-planned-and-unsupported-filesystems).
- **Linux SMB mounts:** The lock of a crashed holder stays held, and a timeout does not name
  the holder. An operator finds the token and releases the lock with `releaseXflock`; see
  [Operator Recovery](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#operator-recovery).
  The lock directory there also keeps an empty `.xflock` file, so that not every
  acquire has to list the directory: a listing while another client changes it can stall that client for
  5 to 9 seconds, and a program that lists the lock directory itself can still do so. To
  remove an unused lock, delete `.xflock` first, then the directory, and never delete a lock
  that may be in use.
- **Paths on Windows:** A path relative to a drive (`C:name`, `\name`) or on a drive that is
  not a letter from A to Z (`1:\name`) is refused.
- **Paths that are not UTF-8:** Node.js has only text for paths, so you cannot lock a path
  below a directory whose name is not valid UTF-8. A relative lock path is refused if the
  working directory has such a name, and so is a path with an unpaired surrogate.
- **Clocks on network file systems:** On a network file system, keep the clock of the client
  within 45 minutes of the clock of the server.
  Otherwise clients remove each other’s staged directories too early.
  Waiting then takes longer, but the lock stays exclusive.
- **Terminated workers:** If you terminate a worker thread that holds a lock, the lock stays
  held until the process exits, unless `releaseXflock` releases it by its token.

## References

For design rationale, operational boundaries, normative wire rules, and port notes, see
the [xflock repository](https://github.com/jlevy/xflock),
[lock reference](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md),
[wire specification](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md), and
[implementation notes](https://github.com/jlevy/xflock/blob/main/docs/xflock-notes.md#implementing-xflock-in-typescript).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
