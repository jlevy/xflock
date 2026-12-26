# `xflock`

Cross-platform, `flock`-free advisory file locking safe across local disks (also in
VMs and containers), SMB, FAT/exFAT, and default-option NFSv3/v4—designed for
interoperable implementations in **Python**, **Rust**, and **TypeScript**.

## Why `xflock`

Simple, portable file locking has been a messy systems problem for decades:

1. **Network drives are normal infrastructure:** NFS, SMB, and cloud/enterprise shared
   volumes routinely sit behind ordinary user paths.
2. **OS advisory locks (`flock` / `fcntl` / `LockFileEx`) fail silently on shared
   mounts:** They degrade to host-local locks, wedge on crashed clients, or break across
   mounts.
3. **FUSE mounts are unsupported in `v0.1`:** Object-store and SFTP FUSE mounts
   (`gcsfuse`, `s3fs`, `rclone mount`, `sshfs`) lack atomic directory semantics or POSIX
   cache guarantees. On Linux, acquire refuses every `FUSE_SUPER_MAGIC` (`0x65735546`)
   mount with `ENOTSUP` (`Unsupported` in Rust)—which also refuses `virtiofs` host-folder
   shares (Docker Desktop, OrbStack, Podman Desktop, Lima, Colima, QEMU) and rootless
   container `fuse-overlayfs`. Local block-device disks inside a VM or container (ext4,
   XFS, APFS, NTFS) are supported as local disks; `virtiofs` validation is planned after
   `v0.1`. On macOS, FUSE mounts such as `sshfs` remain unsupported without automatic
   runtime refusal.
4. **`xflock` uses standard atomic directory operations instead:** Acquirers stage
   `.<name>.locktmp/stage-<token>/owner-<token>.json`, flush it by default
   (`fsync=True`), publish it to `<lock>` in one atomic rename, and retire only
   `owner-<token>.json` on release or dead-owner reclaim—eliminating ABA races by
   construction, with **fail-closed** safety across hosts.
   One empty hidden directory, `.<name>.locktmp/`, stays next to an unlocked lock.

For first-principles design rationale, kernel evidence, and an 8-alternative
comparison, see the [lock reference](docs/xflock-reference.md); for the
language-neutral `xflock f01` wire specification, see
[docs/xflock-spec.md](docs/xflock-spec.md).

## Multi-Language Repository

| Language | Directory | Status | LOC | Runtime Dependencies |
| --- | --- | --- | --- | --- |
| Python (`>=3.11`) | [python/](python/) ([README](python/README.md)) | Implemented (`xflock f01`) | ~4.3k (~14.2k tests) | 0 (stdlib only) |
| Rust (`1.85+`, Edition 2024) | [rust/](rust/) ([README](rust/README.md)) | Implemented (`xflock f01`) | ~7.2k (~9.0k tests) | OS bindings only (`libc`, `windows-sys`) |
| TypeScript (`Node >=20`) | [typescript/](typescript/) ([README](typescript/README.md)) | Implemented (`xflock f01` on Linux and macOS; limited on Windows) | ~5.2k (~12.9k tests) | 0 (Node.js built-ins only) |
| Conformance Suite | [conformance/](conformance/) | Active (Tiers 1–3) | ~4.9k harness (~2.4k tests, ~10.7k JSON) | 0 (stdlib only) |

All three implementations conform to one normative on-disk wire specification
([docs/xflock-spec.md](docs/xflock-spec.md)) and pass the shared
[conformance/](conformance/) vector, parity, differential-fuzzing, and live
cross-language interoperability suite on Linux, macOS, and Windows:

- **Python and Rust** conform fully to `xflock f01` on all three systems.
- **TypeScript** is pure Node.js and conforms fully on Linux and macOS.
  On Windows it is limited: it never reclaims the lock of a dead holder, two concurrent
  releases of one lock can both report success, a file or link that another program creates
  at the lock path during an acquire can be replaced by the lock, and it does not see every
  reparse point.
  Python and Rust reclaim the locks of dead TypeScript holders there.
  The suite names each scenario that TypeScript cannot pass there, with the reason.

See [conformance/fs-policy-matrix.md](conformance/fs-policy-matrix.md),
[python/README.md](python/README.md), [rust/README.md](rust/README.md),
[typescript/README.md](typescript/README.md), and
[docs/development.md](docs/development.md#repository-layout) for the exact platform
capability matrix, package usage, and repository layout.

## Python Quick Start

```python
import json
from pathlib import Path

from xflock import acquire_xflock, xflock

# Portable cross-process lock:
index_path = Path("state/index.json")
with xflock("state/index.lock", timeout=15.0, make_parents=True):
    try:
        data = json.loads(index_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {"count": 0}
    data["count"] += 1
    index_path.write_text(json.dumps(data), encoding="utf-8")

# Split acquire/release with a bound XfLock handle (Git-style operator-only mode):
lock = acquire_xflock("state/index.lock", timeout=15.0, reclaim_dead=False)
try:
    data = json.loads(index_path.read_text(encoding="utf-8"))
    data["count"] += 1
    index_path.write_text(json.dumps(data), encoding="utf-8")
finally:
    lock.release()
```

Recommended `.gitignore` entries (for locks named `*.lock`):

```gitignore
# xflock lock directories and sidecar directories
*.lock/
.*.locktmp/
```

`.<name>.locktmp/` stays when the lock is released, so use a fixed set of lock names.
A new name for each job leaves one empty directory per job, and the parent directory cannot
be removed with `rmdir` until they are gone. You can delete them when no program uses the
lock.

## Choosing a Lock

| Feature | `xflock` | `filelock.FileLock` | `filelock.SoftFileLock` | `filelock.StrictSoftFileLock` | SQLite WAL |
| --- | --- | --- | --- | --- | --- |
| Safe on local Linux, macOS, Windows | ✅ (Python and Rust full f01; TypeScript Linux/macOS full f01, Windows limited) | ✅ | ✅ | ✅ | ✅ |
| Safe on default-option NFS (v3/v4) | ✅ | ❌ | ❌ | ⚠️ (`noac` only) | ❌ |
| Safe on SMB and FAT/exFAT | ⚠️ (no break on Linux SMB) | ❌ | ⚠️ (no break) | ❌ (needs link) | ❌ |
| Never evicts a paused (`SIGSTOP`/sleep) holder | ✅ | ✅ (local) | ✅ (no TTL) | ✅ | ✅ |
| Auto-recovers after local `SIGKILL` / crash | ✅ (not on Linux SMB) | ✅ (kernel) | ⚠️ (local only) | ❌ (manual) | ✅ |
| ABA-safe reclaim, and nothing visible left when unlocked | ⚠️ (empty `.<name>.locktmp/`) | ❌ (stays) | ⚠️ (local only) | ⚠️ (`.filelock/`) | ❌ (DB files) |
| Hot local throughput (~10k+ ops/sec) | ❌ (~1–3 ms) | ✅ (~0.03 ms) | ⚠️ (~0.5–2 ms) | ❌ (30+ syscalls) | ✅ |
| Runtime dependencies | 0 | 0 | 0 | 0 | 0 (stdlib) |

- **Hot local state:** Prefer **SQLite (WAL mode)**, another transactional database, or
  a single-writer daemon; for dedicated host-local regular files, kernel advisory locks
  (`filelock.FileLock`) are faster.
- **Everyday CLI, dev-tool, and agent-app locking:** Use `xflock` whenever user-chosen
  paths may span local disks (also in VMs and containers), SMB, FAT/exFAT, or NFSv3/v4.

## Documentation

- [docs/xflock-reference.md](docs/xflock-reference.md): First-principles design
  rationale, lock selection, operational boundaries, and operator recovery
- [docs/xflock-spec.md](docs/xflock-spec.md): Normative, language-neutral RFC 2119
  `xflock f01` wire and interoperability specification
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
- [SUPPLY-CHAIN-SECURITY.md](SUPPLY-CHAIN-SECURITY.md): 14-day dependency cool-off and
  lockfile policy

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
