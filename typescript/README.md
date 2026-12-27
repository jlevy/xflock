# `xflock` (TypeScript)

Zero-dependency, `flock`-free advisory directory mutex for Node.js, wire-compatible
with the Python and Rust `xflock` implementations on **Linux and macOS** across
local disks (also in VMs and containers), SMB, FAT/exFAT, and default-option NFSv3/v4
(see [Platform and Implementation Notes](#platform-and-implementation-notes) for its
limits on Windows).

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
- **Handle:** `XfLock` (`lockPath`, `token`, `released`, `release()`, `releaseSync()`,
  `Symbol.dispose`, `Symbol.asyncDispose`)
- **Errors:** `LockTimeoutError` (`lockPath`, `holderToken`, `holderState`),
  `LockLostError` (`lockPath`, `token`), and `ForeignEntriesLeftoverError` (`lockPath`,
  `entries`).
  The last one means that the lock is released, but that nobody can acquire it until you
  remove the listed entries, which `xflock` did not create.
- **Types and constants:** `LockOptions`, `ReleaseOptions`, `LockHolderState`,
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
- **Limited on Windows:** Pure Node.js cannot call the Win32 functions that these need, so
  on Windows:
  - `holderState` is never `"running"` or `"dead"`, and a lock whose holder died is never
    reclaimed. Release it with `releaseXflock`, or let a Python or Rust process reclaim it.
  - Two concurrent `releaseXflock` calls for one token in different processes can both
    return `true`.
  - A file or link at the lock path is refused, but the check and the rename are two steps.
    If another program creates a file or link there between them, it is replaced by the
    lock.
  - Reparse points that Node.js does not report as symbolic links are not detected, and
    owner records are not opened through a no-follow handle.
  - Each acquire runs `reg.exe` once to read the machine ID.

  These are limits of this pure-Node package.
  If Windows users come to need reclaim or single-winner release, that will be a separate
  native package.
  Use the Python or Rust package where you need full conformance on Windows.
  See
  [conformance/fs-policy-matrix.md](https://github.com/jlevy/xflock/blob/main/conformance/fs-policy-matrix.md)
  for the differences per system.
- **One hidden directory stays:** `.<name>.locktmp/` stays, empty, next to an unlocked lock.
  Use a fixed set of lock names, not a new one for each job.
- **Unsupported filesystems:** FUSE mounts (`gcsfuse`, `s3fs`, `sshfs`, `fuse-overlayfs`,
  macOS and Windows FUSE), closed or unverified host-to-VM/container folder shares
  (including `virtiofs` in `v0.1`), `9p` (`v9fs`, including WSL2 `/mnt/c`), NFS
  `soft`/`softerr` mounts and `async` exports, and object-store NFS/SMB gateways are
  unsupported. On Linux, acquisition refuses `FUSE_SUPER_MAGIC` mounts (including
  `virtiofs`) with `ENOTSUP` as a best-effort guardrail; other platforms and unsupported
  mount types are not refused automatically. Local block-device disks and named volumes
  inside VMs and containers are supported; see
  [Supported, Planned, and Unsupported Filesystems](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#supported-planned-and-unsupported-filesystems).
- **Linux SMB mounts:** The lock of a crashed holder stays held, and a timeout does not name
  the holder. An operator finds the token and releases the lock with `releaseXflock`; see
  [Operator Recovery](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#operator-recovery).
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
[implementation notes](https://github.com/jlevy/xflock/blob/main/docs/xflock-notes.md#implementing-xflock-f01-in-typescript).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
