# Changelog

All notable user-facing changes to `xflock` are documented here.
The repository version in [`VERSION`](VERSION) follows
[Semantic Versioning](https://semver.org/) and is shared across the Python, Rust, and
TypeScript packages.

## [Unreleased]

One directory per lock. This changes the on-disk layout, so the next version is `0.3.0`.
The `f01` owner record format is unchanged.

### Breaking Changes

- **One directory per lock:** A lock at `job.lock` is now one directory. `job.lock/` is
  created by the first acquire and stays, `job.lock/held/` holds the owner record while
  the lock is held, and stages and release receipts are in `job.lock/` itself. The hidden
  sibling directory `.job.lock.locktmp/` is no longer used.
  - The existence of `job.lock/` no longer means that the lock is held. Test for
    `job.lock/held/`, or run `xflock inspect` and check `status`.
  - `rmdir job.lock` is safe at any time; `rm -rf` of a lock in use can give it two
    holders.
  - A release never creates `job.lock/`. It looks at `job.lock` once, before it changes
    anything, so a symlink there fails as not a directory and leaves its target alone.
  - Files such as `.DS_Store` directly in `job.lock/` no longer block the lock. In
    `job.lock/held/` they still do.
  - A lock path that is an existing directory with other files in it was refused as
    `not_a_lock`, and is now used as the lock directory. Its files are left alone.
  - The recommended `.gitignore` is `*.lock/` alone.
  - On Linux SMB mounts, xflock never lists `job.lock/held/`. Each lock directory there
    keeps a small empty file, `job.lock/.xflock`, which xflock makes after the first
    listing of `job.lock/` that finds no lock of xflock 0.2 or earlier, and never
    removes. Without it, each acquire would list `job.lock/` while others change it, and
    such listings now and then stall every process that uses the lock on that mount, for
    5 to 9 s each time. With it, a process lists `job.lock/` only when it prunes: after its
    first acquire with a timeout, and then at most every 15 minutes.
    So `rmdir job.lock` fails there: to remove a lock directory that no program uses,
    delete `job.lock/.xflock` first. xflock makes the file on no other
    platform, but also on other Linux file systems if it cannot tell what they are.
- **No shared locks with xflock 0.2 or earlier:** The two layouts cannot share a lock.
  An acquire that finds a record of xflock 0.2 or earlier in `job.lock/` fails at once,
  without waiting, with an error that names that record, and `inspect_xflock` reports
  that lock as `invalid` (`unsupported_format`). An older program that finds the new
  layout in use times out. To upgrade:
  1. Stop every program that uses xflock 0.2 or earlier on the lock.
  2. Delete `job.lock/owner-<token>.json`, the record that the error names, if it is
     still there. Do not delete `job.lock` itself: a program of 0.3 may hold the lock by
     then.
  3. Upgrade all those programs to xflock 0.3.
  4. Start them again.

  Afterwards, `.job.lock.locktmp` (for a name that starts with a dot, such as `.app.lock`:
  `.app.lock.locktmp`, or `..app.lock.locktmp` from 0.1.x) is no longer used, and can be
  removed.

  To go back to xflock 0.2 on a Linux SMB mount, stop every program and delete
  `job.lock/.xflock` first. Otherwise 0.2 can never get the lock, and only times out.
- **Lock directories of other users in sticky directories are refused (POSIX):** In a
  sticky directory that all users can write, such as `/tmp`, an acquire fails at once
  with `EPERM` if the lock directory belongs neither to this user nor to the owner of the
  sticky directory. Any user can create a lock directory there first, and its owner can
  then break the lock. Users who share a lock in `/tmp` need a lock directory that root
  creates for them, or a directory that only they can write. A sticky directory that only
  a group can write, such as a team directory with mode `1770`, is used as before.

## [0.2.0] - 2026-12-28

Ergonomics, read-only inspection, single-dot dotfile sidecars, and standalone Python CLI
release across Python, Rust, and TypeScript. The `f01` owner record format is unchanged.

### Features

- **Standalone zero-dependency Python CLI (`xflock`, `uvx xflock`, `python -P -m xflock`):**
  Added `xflock run`, `xflock inspect`, and `xflock release` with `sysexits.h`-aligned exit
  codes (`64`, `73`–`76`, `126`, `127`), structured `xflock-cli/v1` JSON output, strict
  numeric option validation, four-phase POSIX signal forwarding and Wait and Cooperative
  Exit (WCE), direct child execution (`shell=False`, `close_fds=False`), and Windows batch
  and unsigned crash-code handling (`docs/xflock-cli.md`), verified by a cross-platform
  black-box CLI conformance suite (`conformance/cli/`).
- **Strictly read-only lock inspection across all three languages:** Exported
  `inspect_xflock` in Python and Rust and `inspectXflock` / `inspectXflockSync` in
  TypeScript, returning `LockInfo` (`status`, `holder_state`, `invalid_reason`, `owner`,
  `token`, `record_token`, capped Unicode-scalar-sorted `foreign_entries`, and `detail`)
  without creating sidecars, modifying timestamps, or reclaiming locks (respecting
  `XF-INS-05` on Linux SMB and skipping `XF-NAM-05` for operator inspection on FUSE mounts).
- **Public lock-name validation across all three languages:** Exported
  `is_valid_lock_name` in Python and Rust and `isValidLockName` in TypeScript to validate
  candidate lock filenames against `XF-NAM-02`.
- **Single-dot sidecar naming for dotfile locks (`XF-LAY-02`):** Dotfile lock names
  starting with `.` now use `<parent>/<name>.locktmp/` (for example, `.settings.lock` uses
  `.settings.lock.locktmp/` instead of `..settings.lock.locktmp/`), while ordinary names
  continue to use `<parent>/.<name>.locktmp/`.

### Breaking Changes

- **Unified `XfLockError` exception hierarchy (Python and TypeScript):** Added
  `XfLockError` (`lock_path` / `lockPath`) as the single base class for `LockTimeoutError`,
  `LockLostError`, `ForeignEntriesLeftoverError` (now also carrying `token`), and
  `LockWrongProcessError` (`lock_path`, `token`, `owner_pid`, `current_pid`). In Python,
  `ForeignEntriesLeftoverError` no longer subclasses `OSError` and `LockWrongProcessError`
  no longer subclasses `RuntimeError`; catch `(XfLockError, OSError)` in code that handles
  both protocol and filesystem errors.
- **Dotfile lock sidecar migration:** When upgrading an existing dotfile lock from `v0.1.x`
  (which created `..<name>.locktmp/`), wait until all callers are stopped and the lock is
  released, then remove the old empty `..<name>.locktmp/` directory. Avoid using
  confusingly similar lock names in the same directory (such as `foo.lock` and `.foo.lock`
  at once, which share `.foo.lock.locktmp/`).

### Documentation

- **CLI reference and streamlined guides:** Added `docs/xflock-cli.md`, updated Operator
  Recovery in `docs/xflock-reference.md` to lead with `xflock inspect` and `xflock release`,
  documented safe lock-name construction and unified error handling across package READMEs,
  and stated the pure-Node Windows Win32 FFI boundary concisely in `README.md` and
  `typescript/README.md`.

## [0.1.1] - 2026-12-27

Patch release validating end-to-end tokenless OIDC Trusted Publishing across PyPI,
crates.io, and npm and updating release documentation. No protocol, API, or runtime
behavior changes from `0.1.0`.

### Documentation

- **Steady-state publishing runbook:** Updated `docs/publishing.md` and `AGENTS.md` to
  document the live `release` GitHub Environment, `Protect release tags` ruleset,
  tokenless OIDC Trusted Publishing across all three registries, and post-`v0.1.0`
  release verification.

## [0.1.0] - 2026-12-27

Initial multi-language release implementing the normative `xflock` wire protocol
across Python, Rust, and TypeScript.

### Features

- **Normative `xflock` directory mutex protocol:** Cross-platform, `flock`-free
  advisory file locking safe across local disks (also in VMs and containers), SMB,
  FAT/exFAT, and default-option NFSv3/v4, using staged `owner-<token>.json` commits,
  token-named ABA-safe retirement, bounded sidecar pruning, and fail-closed local
  dead-owner reclamation.
- **Python package (`xflock`, Python 3.11 or newer):** Zero-dependency standard-library
  implementation providing `xflock`, `acquire_xflock`, `release_xflock`, `XfLock`,
  `LockTimeoutError`, `LockLostError`, `ForeignEntriesLeftoverError`, and
  `LockHolderState`.
- **Rust crate (`xflock`, Edition 2024, MSRV 1.85):** Native library with minimal OS
  bindings (`libc` on Unix, narrow `windows-sys` features on Windows) providing
  `with_xflock`, `acquire_xflock`, `release_xflock`, `XfLock` with a `release` that can be
  tried again and a panic-safe `Drop`, `LockOptions`, and typed `LockError` and
  `WithLockError`.
- **TypeScript package (`xflock`, Node.js 20 or newer):** Zero-dependency ESM package
  with `.d.mts` declarations, an asynchronous API
  that yields to the event loop between polls and accepts an `AbortSignal`, and
  `Symbol.dispose` and `Symbol.asyncDispose` support, providing `withXflock`,
  `withXflockSync`, `acquireXflock`, `acquireXflockSync`, `releaseXflock`,
  `releaseXflockSync`, `XfLock`, `LockTimeoutError`, `LockLostError`, and
  `ForeignEntriesLeftoverError`.
- **Cross-language interoperability:** Python, Rust, and TypeScript processes contend
  safely on shared lock directories, support cross-language operator release by token,
  and reclaim proven-dead local holders across languages. The owner record is one flat JSON
  object with a self-descriptive format tag (`"f01"`), and every format reads the records
  of earlier ones.

### Known Limits

- **Hidden directory:** One empty directory, `.<name>.locktmp/`, stays next to each lock.
  You may delete it when no process uses the lock.
- **Lock names:** The last component of a lock path is up to 128 ASCII letters, digits, `_`,
  `-`, and `.`, not starting with `-`, not ending with `.` or `.locktmp`, and not a Windows
  device name such as `NUL`.
- **SMB mounts on Linux:** The lock of a dead holder is not reclaimed automatically, and a
  timeout names no holder, because listing `<lock>/` or opening a record in it can hang
  the client kernel. An operator releases the lock by its token; automatic reclaim there is
  planned.
- **Unsupported filesystems:** FUSE mounts, closed or unverified host-to-VM/container
  folder shares (including `virtiofs` in `v0.1`), `9p` (`v9fs`, including WSL2 `/mnt/c`),
  NFS `soft`/`softerr` mounts and `async` exports, and object-store NFS/SMB gateways are
  unsupported. On Linux, acquiring a lock on a `FUSE_SUPER_MAGIC` mount (including
  `virtiofs`) fails with `ENOTSUP` (`Unsupported` in Rust) as a best-effort guardrail;
  other platforms and unsupported mount types are not refused automatically. Local
  block-device disks and named volumes inside VMs and containers are supported; see
  [Supported, Planned, and Unsupported Filesystems](docs/xflock-reference.md#supported-planned-and-unsupported-filesystems).
- **Windows paths:** `C:name`, `\name`, and a drive that is not a letter are refused.
- **TypeScript on Windows:** Never reclaims the lock of a dead holder, and two concurrent
  releases of one lock can both report success. A file or link that another program creates
  at the lock path during an acquire can be replaced by the lock.
- **TypeScript paths:** Cannot name a lock below a directory whose name is not valid UTF-8,
  and refuses a relative lock path if the working directory has such a name.
- **Python on Windows:** Paths longer than 260 characters need the system setting
  `LongPathsEnabled` or a `\\?\` path.

See the [TypeScript README](typescript/README.md#platform-and-implementation-notes) and the
[policy matrix](conformance/fs-policy-matrix.md) for details.

### Documentation

- **Protocol and operations documentation:** Added the normative `xflock` wire
  specification (`docs/xflock-spec.md`), design rationale and operational boundaries
  (`docs/xflock-reference.md`), implementation notes (`docs/xflock-notes.md`),
  network-filesystem QA runbook (`docs/network-fs-qa.md`), and release publishing guide
  (`docs/publishing.md`).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
