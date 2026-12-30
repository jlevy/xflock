# `xflock`

Better cross-platform file locking in **Python**, **Node**, and **Rust**.

`xflock` is a `flock`-free advisory directory mutex built around one language-neutral wire
specification with zero third-party runtime dependencies (OS bindings only in Rust). It
works across Linux, macOS, and Windows, on local disks (including guest disks and named
volumes in VMs and containers), FAT/exFAT, Windows and Linux SMB, and default-option
NFSv3/v4 (with documented pure-Node limits on Windows; macOS SMB `smbfs` is unsupported).

## Why `xflock`

Portable file locking has been a brittle systems problem for decades, even on local disks:

- **Ordinary paths span many platforms and mounts:** Code written for a local file ends up
  running across Linux, macOS, Windows, VMs, containers, removable drives, SMB shares, and
  NFS home directories.
- **OS advisory locks (`flock`, `fcntl`, `LockFileEx`) break, hang, or jam across mounts:**
  POSIX `fcntl` drops a process’s locks when *any* thread closes a file descriptor to the
  same inode; `flock` suffers inode-unlink races locally, and on NFS can silently degrade to
  host-local locks, hang callers in uninterruptible kernel waits (`lockd` / `statd` or
  lease stalls), or leave locks jammed indefinitely after a client crash; and Windows
  `LockFileEx` brings mandatory-locking and sharing-violation traps.
- **`xflock` uses atomic directory operations instead:** Acquirers stage a complete owner
  record, flush it by default (`fsync=True`), publish the lock directory in one atomic
  rename, and retire only the token-named owner file on release or dead-owner reclaim. That
  eliminates **ABA races** (where a delayed actor deletes a successor’s live lock) by
  construction, never evicts a paused or sleeping holder, recovers automatically from
  proven-dead local crashes using tight same-machine identity checks, and stays
  **fail-closed** across hosts.
- **Independently implemented and verified across three languages:** Python, Rust, and
  TypeScript each implement the `xflock` specification natively and are verified together
  with a shared conformance suite, 3-way differential fuzzing, commit-boundary fault
  injection, and live kernel tests on NFS, SMB, and local disk formats.

For lock selection, kernel evidence, and an 8-alternative comparison, see the
[lock reference](docs/xflock-reference.md); for the first-principles walkthrough of
protocol design forks and on-disk layout trade-offs, see
[docs/xflock-design.md](docs/xflock-design.md); and for the normative `xflock` wire
specification, see [docs/xflock-spec.md](docs/xflock-spec.md).

### Filesystem Scope

`xflock`’s aim is to support all common filesystems on Linux, macOS, and Windows where
reliable file locking is reasonably possible, and to be explicit about less common or
non-POSIX filesystems where file locking is inherently difficult or unreliable.

FUSE mounts (`gcsfuse`, `s3fs`, `sshfs`, `fuse-overlayfs`, macOS and Windows FUSE), closed
or unverified host-to-VM/container folder shares (including `virtiofs`), `9p`
(`v9fs`, including WSL2 `/mnt/c`), macOS SMB (`smbfs`), NFS `soft`/`softerr` mounts and
`async` exports, and object-store NFS/SMB gateways are not supported. On Linux, acquisition refuses
`FUSE_SUPER_MAGIC` mounts (including `virtiofs`) with `ENOTSUP` (`Unsupported` in Rust) as
a best-effort guardrail; other platforms and mount types are not refused automatically. See
[Supported, Planned, and Unsupported Filesystems](docs/xflock-reference.md#supported-planned-and-unsupported-filesystems).

## How It Works

For a lock at `state/example.lock`, `xflock` keeps everything inside one self-contained
container directory on disk (`f02`):

```text
state/example.lock/                                  # Persistent container directory (parent stays quiet)
├── .xflock-f02                                      # Immutable 0-byte layout marker
├── held/                                            # Present iff held (absent or empty when unlocked)
│   └── owner-20261219T143012Z-481920-k8f2x9q1….json # Flat JSON owner record ("xflock": "f02")
├── stage-<token>/owner-<token>.json                 # Staged before same-dir atomic publish rename
├── retire-<attempt_id>.json                         # Temporary retirement receipt, then unlinked
└── clean-<id>/                                      # Detach-first pruning of expired stages
```

1. **Verify or initialize container:** Verify `example.lock/` and its immutable 0-byte
   `.xflock-f02` marker via `lstat` (zero `listdir` on the hot path; one-time
   initialization refuses non-empty unrelated directories and legacy `f01` locks fail-fast
   off Linux SMB).
2. **Stage and flush:** Write the flat JSON owner record (`host`, `pid`, keyed
   `machine_id`, `boot_id`, namespaces, and process start time) into
   `example.lock/stage-<token>/owner-<token>.json` and flush it (`fsync=True` by default).
3. **Publish atomically:** Rename `example.lock/stage-<token>/` onto `example.lock/held/` in
   one same-directory atomic rename. Renaming onto an existing non-empty directory fails
   atomically on POSIX, Windows, SMB, and NFS, so at most one contender can acquire the
   lock and the lock is born with complete owner metadata.
4. **Retire by token:** On release or proven-dead local reclaim, move *only*
   `example.lock/held/owner-<token>.json` into `example.lock/retire-<attempt_id>.json` (or
   unlink it in place if the disk is full), call `rmdir(example.lock/held)`, and unlink the
   receipt. Because every retirement names an exact token, a delayed actor can never remove
   a successor’s live lock. The idle container (`example.lock/.xflock-f02`) stays on disk;
   remove it offline when no process uses the lock via `clean_xflock` / `xflock clean`.

All three libraries also provide read-only lock inspection (`inspect_xflock`), safe
offline container cleanup (`clean_xflock`), and lock-name validation (`is_valid_lock_name`).

## Multi-Language Repository

| Language | Directory | Status | LOC | Runtime Dependencies |
| --- | --- | --- | --- | --- |
| Python (`>=3.11`) | [python/](python/) ([README](python/README.md)) | Full conformance | ~7.7k (~6.7k core + ~1.0k CLI; ~18.0k tests) | 0 (stdlib only) |
| Rust (`1.85+`, Edition 2024) | [rust/](rust/) ([README](rust/README.md)) | Full conformance | ~7.0k (~7.9k tests) | OS bindings only (`libc`, `windows-sys`) |
| TypeScript (`Node >=20`) | [typescript/](typescript/) ([README](typescript/README.md)) | Full on Linux and macOS; limited on Windows | ~7.6k (~16.3k tests) | 0 (Node.js built-ins only) |
| Conformance Suite | [conformance/](conformance/) | Active (vectors, scenarios, fault tests, 3-way interop, CLI) | ~6.8k harness (~2.6k tests, ~12.0k JSON) | 0 (stdlib only) |

All three implementations conform to one normative on-disk wire specification
([docs/xflock-spec.md](docs/xflock-spec.md)) and are verified together by the shared
[conformance/](conformance/) vector, parity, differential-fuzzing, and live
cross-language interoperability suite on Linux, macOS, and Windows.
Python and Rust conform fully on all three systems.
TypeScript conforms fully on Linux and macOS and provides mutual exclusion on Windows,
but is limited on Windows because Node.js has no built-in Win32 FFI (unlike Python’s
`ctypes` or Rust’s `windows-sys`) and `xflock` ships zero native addons—so automatic
dead-owner reclaim and single-winner concurrent NTFS release require Python or Rust there
(details in [typescript/README.md](typescript/README.md#platform-and-implementation-notes)
and [conformance/fs-policy-matrix.md](conformance/fs-policy-matrix.md)).

See [python/README.md](python/README.md), [rust/README.md](rust/README.md),
[typescript/README.md](typescript/README.md), and
[docs/development.md](docs/development.md#repository-layout) for installation, API
details, and repository layout.

## Quick Start

All three packages share the same lock directory format and interoperate across processes.
See [docs/xflock-cli.md](docs/xflock-cli.md) for the standalone CLI contract, and
[python/README.md](python/README.md), [rust/README.md](rust/README.md), and
[typescript/README.md](typescript/README.md) for installation instructions and full APIs.

### Command-Line Interface

The standalone `xflock` CLI ships in the Python package (`xflock`, `uvx xflock`, or
`python -P -m xflock`):

```shell
# Run a shell command under an exclusive lock (creates missing parents with -p):
uvx xflock run -p state/example.lock -- ./update-state.sh

# Inspect a lock without modifying disk (human-readable or xflock-cli/v1 JSON):
uvx xflock inspect --json state/example.lock

# Retire a verified dead lock safely by exact token:
uvx xflock release --token <TOKEN> state/example.lock

# Remove an idle lock container offline (when no process uses the lock):
uvx xflock clean state/example.lock
```

See [docs/xflock-cli.md](docs/xflock-cli.md) for exit codes, signal handling, the
self-re-exec Bash script pattern, and platform caveats.

### Python

```python
import json
from pathlib import Path

from xflock import xflock

counter_path = Path("state/counter.json")
with xflock("state/example.lock", timeout=15.0, make_parents=True):
    try:
        data = json.loads(counter_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {"count": 0}
    data["count"] += 1
    counter_path.write_text(json.dumps(data), encoding="utf-8")
```

### Rust

```rust
use std::time::Duration;
use xflock::{LockOptions, with_xflock};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(15))
        .make_parents(true);

    with_xflock("state/example.lock", &opts, |_held| -> std::io::Result<()> {
        // Exclusive critical section.
        Ok(())
    })?;
    Ok(())
}
```

### TypeScript

```ts
import { withXflock } from "xflock";

await withXflock("state/example.lock", { timeoutMs: 15_000, makeParents: true }, async () => {
  // Exclusive critical section (also available as withXflockSync, or acquireXflock with `await using`).
});
```

### Recommended `.gitignore`

For locks named `*.lock`:

```gitignore
# xflock lock container directories
*.lock/
```

The idle container directory (`*.lock/` containing `.xflock-f02`) stays after release, so
use a fixed set of distinct lock names rather than a new name per job (see
[On-Disk Layout, Paths, and Naming Grammar](docs/xflock-spec.md#1-on-disk-layout-paths-and-naming-grammar)).
Remove an idle container offline with `xflock clean <LOCK_PATH>` or `clean_xflock()`.

## Choosing a Lock

- **Do you need high-frequency local state (~10k+ ops/sec)?** Prefer
  **[SQLite (WAL mode)](https://www.sqlite.org/wal.html)**, another transactional database,
  or a single-writer daemon. For dedicated host-local regular files where a database is
  unnecessary, kernel advisory locks such as
  [`filelock.FileLock`](https://github.com/tox-dev/filelock) (`flock` / `LockFileEx`,
  ~0.03 ms) are much faster.
- **Do you need everyday CLI, dev-tool, or agent-app locking across mixed platforms and
  mounts?** Use **`xflock`** whenever paths may span local disks (including guest disks and
  named volumes in VMs and containers), FAT/exFAT, Windows or Linux SMB, or default-option
  NFSv3/v4, without `flock` hangs or timer-based leases.
- **Comparing Python `flock`-free locks too?**
  [`tox-dev/filelock`](https://github.com/tox-dev/filelock) also provides `SoftFileLock`
  and `StrictSoftFileLock` alongside `FileLock`. For [`flufl.lock`](https://gitlab.com/flufl/flufl.lock),
  [`proper-lockfile`](https://github.com/moxystudio/node-proper-lockfile), and
  [Git `.lock`](https://github.com/git/git/blob/master/lockfile.c), see the
  [8-alternative comparison](docs/xflock-reference.md#comparison-with-alternative-locking-mechanisms).
- **Explicit non-goals (`LOCK_SH` and `pass_fds`):** `xflock` is strictly an exclusive
  mutex scoped to the acquiring process. Shared reader locks (`LOCK_SH` / read-write
  locks) and child-process file-descriptor lock inheritance (`pass_fds`) are out of scope;
  keep OS `flock`/`fcntl` or a database for shared-reader locks, and use `xflock run` when
  a wrapper should hold a lock across a child command’s lifetime. When migrating a path
  from legacy 0-byte `fcntl.flock` files, see the safe migration recipe in
  [Migrating from Legacy 0-Byte `fcntl.flock` Files](docs/xflock-reference.md#migrating-from-legacy-0-byte-fcntlflock-files).

| Feature | `xflock` | `filelock.FileLock` | `filelock.SoftFileLock` | `filelock.StrictSoftFileLock` | SQLite WAL |
| --- | --- | --- | --- | --- | --- |
| Local disks (Linux, macOS, Windows) | ✅ Py/Rs (all OSes), TS (Linux/macOS)<br>⚠️ TS on Windows (no auto-reclaim) | ✅ | ✅ | ✅ Linux, macOS, Windows (NTFS)<br>❌ No FAT/exFAT (needs hard links) | ✅ |
| Default-option NFS (v3 / v4) | ✅ Hard mounts (Linux nfsd verified) | ❌ | ❌ | ⚠️ Requires `noac` | ❌ |
| ABA-safe release and reclaim | ✅ | ⚠️ Unlink race | ✅ Local reclaim<br>❌ Racy POSIX release | ✅ | ✅ |
| Paused-holder safety (no TTL eviction) | ✅ | ✅ (local) | ✅ (default; no TTL) | ✅ | ✅ |
| Automatic local crash recovery | ✅ Local disks, NFS, Win SMB (Py/Rs; TS on Linux/macOS)<br>❌ Manual on Linux SMB, TS on Windows, container reboots | ✅ (kernel) | ⚠️ Local disks only (empty-file gap) | ❌ (manual) | ✅ |
| SMB network shares | ✅ Windows 3.1.1 (full)<br>⚠️ Linux 3.0 (lock/release; no owner inspect or auto-reclaim)<br>❌ macOS `smbfs` (unsupported) | ❌ | ⚠️ Lock/release only (no auto-reclaim) | ❌ (needs hard links) | ❌ |
| High-frequency local ops (~10k+ ops/sec) | ❌ (~1–3 ms Py/Rs; TS slower on macOS/Win) | ✅ (~0.03 ms) | ⚠️ (~0.5–2 ms) | ❌ (30+ syscalls) | ✅ |
| Runtime dependencies | 0 (Rust: OS bindings only) | 0 | 0 | 0 | 0 (Python stdlib) |

## FAQ

### Is file locking really this complex?

The locking protocol itself is small (stage, atomic directory rename, token-named retire).
What takes ~6.7k core LOC of Python (plus ~1.0k LOC for the CLI)—under half of
[`tox-dev/filelock`](https://github.com/tox-dev/filelock)’s ~16.1k LOC (a 69-file
multi-lock package covering kernel, soft, strict, read-write, lease, and async locks)—is
handling real OS and filesystem behavior without cutting safety corners:

- **Safe local crash recovery:** Proving a holder is truly dead across Linux (`/proc`,
  PID/time namespaces, `hidepid=2`, authentic `boot_id`, zombie thread-group leaders),
  macOS (`proc_pidinfo`, `gethostuuid`, `kern.bootsessionuuid`), and Windows (`OpenProcess`,
  `WaitForSingleObject`, `GetProcessTimes`, `MachineGuid`, exclusive `FileRenameInfo`
  handles without `FILE_SHARE_DELETE`, reparse points).
- **Real network-filesystem failure modes:** Lost NFS `RENAME` replies, `ESTALE` and stale
  directory delegations, `.nfsXXXX` silly-renames, delayed-allocation power-cut durability
  (`fsync=True`), and Linux `cifs.ko` / Samba quirks.

### How do other projects usually handle file locks?

Most well-known projects either accept manual recovery, restrict themselves to local disks,
or run into kernel-lock traps in production:

- **[Git](https://github.com/git/git/blob/master/lockfile.c) (`lockfile.c`):** Avoids
  `flock` with single-file `O_CREAT | O_EXCL` `.lock` files and does no automatic crash
  recovery at all—after a crash, users remove the stale `.lock` file by hand.
- **[Astral `uv`](https://github.com/astral-sh/uv):** Uses lock-free content-addressed
  files on hot paths and limits Rust’s `flock` (`std::fs::File::lock`, stabilized in Rust
  1.89) to mutable cache and environment directories, yet still hits the classic
  kernel-lock catalog in the wild: permanent `.lock` files left behind to avoid the `flock`
  unlink race, NFSv4 read-only `EBADF`, silent mutual-exclusion breaks between NFS clients
  and server-local processes, hard failures on Lustre and object-store FUSE (object-store
  FUSE is unsupported by all filesystem locks, including `xflock`), and blocked waiters
  exhausting async thread pools (see
  [primary-source evidence](docs/xflock-reference.md#why-kernel-locks-fail-on-shared-and-user-chosen-mounts)).
- **[SQLite](https://www.sqlite.org/wal.html):** Uses OS byte-range locks (`fcntl` /
  `LockFileEx`) and explicitly restricts mutable databases to local disks, not NFS or SMB.
- **Standalone libraries:** For hot local regular files (~0.03 ms),
  [`filelock.FileLock`](https://github.com/tox-dev/filelock) (Python) and
  `std::fs::File::lock` (Rust) use kernel advisory locks, while Node.js’s built-in
  `node:fs` has no `flock` API at all. Among `flock`-free libraries, the closest
  alternatives are `filelock.SoftFileLock` and `StrictSoftFileLock` (Python),
  [`flufl.lock`](https://gitlab.com/flufl/flufl.lock) (Python), and
  [`proper-lockfile`](https://github.com/moxystudio/node-proper-lockfile) (Node.js). See
  the [8-alternative comparison](docs/xflock-reference.md#comparison-with-alternative-locking-mechanisms).

### Why use `xflock` instead of those alternatives?

`xflock` builds on the same `flock`-free, fail-closed philosophy as Git’s `.lock` files
and generalizes it into a standalone, multi-file, multi-language library. It adds complete
owner metadata from birth, ABA-safe release and reclaim, and automatic crash recovery for
proven-dead local holders (pass `reclaim_dead=False` for Git-style operator-only
recovery). Compared with other `flock`-free libraries, it avoids timer-based leases that
evict paused or sleeping holders (`flufl.lock`, `proper-lockfile`), hard-link or `noac`
requirements that break on SMB, FAT/exFAT, or default NFS (`StrictSoftFileLock`), and
empty-file or ABA-reclaim gaps (`SoftFileLock`), with zero third-party runtime
dependencies (OS bindings only in Rust).

### Why a directory lock instead of a single atomic lock file?

Simple single-file operations each miss a critical guarantee:

- **Atomic file rename (`os.replace` / `rename`):** Renaming a temporary file onto an
  existing regular file silently *overwrites* it on POSIX, so it cannot provide mutual
  exclusion. No-replace file renames (`RENAME_NOREPLACE` / `RENAME_EXCL`) are not portable
  across all OSes, NFS, SMB, and exFAT.
- **Exclusive file create (`O_CREAT | O_EXCL`):** The file is born empty, leaving a window
  where a crashed process leaves a 0-byte file with no owner metadata. Releasing or
  reclaiming by `unlink(lock)` also has an ABA race unless the filesystem supports
  `RENAME_EXCHANGE` or hard links (`link(2)`), which break on SMB, FAT/exFAT, or default
  NFS.

Renaming a pre-populated directory (`stage-<token>/`) onto `<lock>/held/` avoids both
traps: it fails atomically when `<lock>/held/` is non-empty on every supported OS and
filesystem, publishes complete owner metadata in one same-directory step, and lets release
and reclaim target only `owner-<token>.json` by token name.

### Is it mature, and how thoroughly is it tested?

It is new (first released December 2026), unlike `filelock.FileLock`, `flufl.lock`, or SQLite,
which have over a decade of production use. To build confidence early, `xflock` pairs a
normative specification with extensive multi-tier testing (~44.8k LOC of tests across the
repository):

- **~1,280 automated unit, integration, and conformance tests** across Python (~673 total:
  ~440 library and CLI tests plus ~233 repo and release verifier tests), TypeScript
  (298 per OS), Rust (103–112 per OS, with one test exercising all 112 catalog faults),
  and the conformance harness (198), running on Linux, macOS, and Windows in CI.
- **100% normative spec traceability:** All 46 `XF-*` requirements are mapped to 476
  language-neutral JSON vectors (backed by 147 hand-worked goldens), 40 cross-language
  black-box scenarios executed against packaged artifacts (including explicit legacy `f01`
  refusal and `clean_xflock`), 14 packaged black-box CLI conformance scenarios, 112
  commit-boundary fault injections per language, and seeded 3-way differential fuzzing of
  Layer 0 protocol functions (2,000 cases per run).
- **Live kernel and multi-host filesystem tests:** CI exercises Python and simultaneous
  3-language (Python, Rust, and TypeScript) contention with crash recovery on real kernel
  **NFSv3, NFSv4.1, and NFSv4.2** (two distinct NFS clients), **Linux SMB 3.0** (with and
  without `serverino`, using operator token release under `XF-INS-05`), **Windows SMB
  3.1.1** (dual loopback UNC endpoints with `TerminateProcess` cross-language dead-holder
  reclaim), and **local disk formats** (`btrfs`, `xfs`, `vfat`, `exfat`, `tmpfs`, and
  `overlayfs`; `ext4`, APFS, and NTFS run the full unit and conformance suites in CI, with
  manual `ext4` `SIGKILL` and power-cut stress). A weekly and pre-release Python multi-host
  QEMU VM lab exercises remote crashes, server restarts, and network partitions.

Each implementation is also compact (~6.7k–7.6k core LOC) enough to inspect directly.

### Why does `<lock>/` (with `.xflock-f02`) stay behind after release?

Removing and recreating a shared container directory under contention triggers stale-handle
and directory-delegation failures across NFS, SMB, macOS, and Windows. Keeping one idle
container directory keeps `<parent>` untouched after first use and makes publish a
same-directory atomic rename; use a fixed set of lock names and remove an idle container
with `xflock clean <LOCK_PATH>` or `clean_xflock()` only when no process uses the lock.

## Known Issues

- **Linux 7.0+ NFSv4.1/v4.2 `SIGKILL` directory-delegation stalls
  ([#31](https://github.com/jlevy/xflock/issues/31)):** An upstream Linux 7.0+ client bug
  in `_nfs4_proc_getattr()` (observed through Linux 7.5-rc1) can orphan a server directory
  delegation when a contending process is killed with `SIGKILL` mid-`GET_DIR_DELEGATION`,
  stalling conflicting mutations inside `<lock>/` for up to the server lease period plus
  recall grace (~90 s default, observed ~103–119 s; blocks the Node.js event loop for
  synchronous `node:fs` calls in TypeScript). **Scope:** affects Linux 7.0+ NFSv4.1/v4.2
  clients with default `nfsv4.directory_delegations=Y` under `SIGKILL` (~0.2% of
  continuous `SIGKILL` stress rounds); does **not** affect NFSv3, Linux `< 7.0`, non-Linux
  clients, local disks, SMB, or normal exits. **Mutual exclusion is preserved
  (`overlaps=0`).** Workaround: set `nfsv4.directory_delegations=N` on affected Linux
  clients **before mounting** (never toggle at runtime while delegations are held).

For full filesystem and platform boundaries (including Linux SMB `XF-INS-05` zero-listing
rules and pure-Node Windows limits), see
[Operational Boundaries](docs/xflock-reference.md#operational-boundaries).

## Documentation

- [docs/xflock-cli.md](docs/xflock-cli.md): Standalone CLI reference (`xflock run`,
  `xflock inspect`, `xflock release`, `xflock clean`, exit codes, `xflock-cli/v1` JSON
  schema, and signal handling)
- [docs/xflock-reference.md](docs/xflock-reference.md): Lock selection, supported and
  unsupported filesystems, operational boundaries, and operator recovery
- [docs/xflock-design.md](docs/xflock-design.md): First-principles derivation of the key
  protocol design forks, why simpler alternatives fail, and the `f02` container layout
  analysis
- [docs/xflock-spec.md](docs/xflock-spec.md): Normative, language-neutral RFC 2119
  `xflock` wire and interoperability specification
- [docs/xflock-notes.md](docs/xflock-notes.md): Living non-normative implementation
  notes (CPython, Rust, TypeScript), verification boundary, and public API notes
- [conformance/fs-policy-matrix.md](conformance/fs-policy-matrix.md): Layer 1 and Layer 2
  OS and filesystem policy matrix across Python, Rust, and TypeScript
- [docs/development.md](docs/development.md): Repository layout, multi-language
  workflows (`Makefile`, `uv`, `cargo`, `pnpm`), maintenance modes, and supply-chain
  controls
- [docs/network-fs-qa.md](docs/network-fs-qa.md): Loopback NFS/SMB, disk-format,
  power-cut durability, and multi-host QEMU VM QA runbook
- [docs/publishing.md](docs/publishing.md): Synchronized multi-channel release process
  for PyPI, crates.io, and npm
- [CHANGELOG.md](CHANGELOG.md): Release notes and known limits per version
- [SUPPLY-CHAIN-SECURITY.md](SUPPLY-CHAIN-SECURITY.md): 14-day dependency cool-off and
  lockfile policy

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
