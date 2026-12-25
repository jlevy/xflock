# Layer 1 and Layer 2 Filesystem and Process-Liveness Policy Matrix

Source-to-target policy matrix mapping every OS and filesystem operation in the Python
reference implementation (`python/src/xflock/_fs.py`, `python/src/xflock/_liveness.py`,
and direct `os.*` primitives in `locking.py`) to the shipped Rust
(`rust/src/{fs,liveness}.rs`) and TypeScript (`typescript/src/{fs,liveness}.ts`)
implementations of [`xflock/v1.0`](../docs/xflock-spec.md).

The TypeScript package is pure Node.js (`>= 20`) without dependencies.
It uses `node:fs` on every system, and system utilities for what `node:fs` cannot tell on
macOS and Windows.
Its limits on Windows, marked as Windows boundaries below, are properties of this pure-Node
package.
If Windows users come to need reclaim of dead owners or a single winner of concurrent
releases, that will be a separate native package.

## Layer 1 Core Filesystem Primitives (`_fs.py` and `locking.py`)

| # | Operation / Python Symbol | POSIX (Linux and macOS) Semantics | Windows Semantics | Error Handling and Retries | Symlink, Junction, and Reparse Refusal | Rust (`libc` and `windows-sys`) Mapping | TypeScript (`typescript/src/fs.ts`, pure Node.js `>= 20`) Mapping and Boundaries |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Non-replacing atomic directory rename (`os.rename`) and exclusive Rule 4 file retirement (`_rename_file_exclusive_on_win32`) | `rename(2)` for atomic directory publish (`stage -> lock`), retire receipt move (`owner -> retire`), and detach-first cleanup (`stage -> clean`) | Directory publish and `stage -> clean`: `MoveFileExW(src, dst, 0)` (**no** replace flag). Rule 4 file retirement (`owner -> retire`): `CreateFileW(DELETE, FILE_SHARE_READ \| FILE_SHARE_WRITE, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT)` (omitting `FILE_SHARE_DELETE`) and `SetFileInformationByHandle(FileRenameInfo, ReplaceIfExists=0)` so concurrent retirers cannot both rename the same MFT entry (unlike `MoveFileExW`, which opens with `FILE_SHARE_DELETE` and allows dual-winner concurrent release on NTFS) | Caller reconciles `ENOENT`/`ESTALE`/`EINVAL` and contention (`EEXIST`, `ENOTEMPTY`, `EACCES`, `EPERM`, `EBUSY`); Windows wraps in `_retry_win_permission`; a failed acquire asks its stage directory whether a refused publish rename ran (`XF-PUB-02`) | Must never replace an existing directory symlink, NTFS junction, regular file, or retire receipt | Unix: `libc::rename` or `std::fs::rename`. Windows: `MoveFileExW(src, dst, 0)` with `\\?\` verbatim paths for directory publish and cleanup (never `std::fs::rename`, which passes `MOVEFILE_REPLACE_EXISTING`), and `win_rename_file_exclusive_for_retire` (`CreateFileW(DELETE, FILE_SHARE_READ \| FILE_SHARE_WRITE, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT)` without `FILE_SHARE_DELETE` and `SetFileInformationByHandle(FileRenameInfo, ReplaceIfExists=0)` on `\\?\` paths) for Rule 4 retirement | POSIX: `fs.renameSync` (`rename(2)`). **Windows fail-closed boundary (`XF-PUB-03`, `XF-RET-01`):** `fs.renameSync` calls libuv `uv_fs_rename`, which invokes `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)` with `FILE_SHARE_DELETE`. Before each rename on Windows, pure Node looks at the destination with `lstat` and refuses a file or a link: `ENOTDIR` for the publish, `EEXIST` for a retire receipt or a `clean-<id>/` directory. `MoveFileExW` itself replaces no directory. Two gaps remain: a file or link that another program creates between the check and the rename is replaced, and two concurrent releases of one token on NTFS can both return `true`. Neither gap lets in a second holder |
| 2 | Exclusive staged owner write, flush, and checked single close (`os.open`/`write`/`close`) | `O_WRONLY \| O_CREAT \| O_EXCL \| O_NOFOLLOW \| O_CLOEXEC`, mode `0o664`; full write loop; `_fsync_if_supported`; detach `fd`; single `os.close(fd)` | Adds `O_BINARY`; `FlushFileBuffers` via `kernel32` before single `os.close(fd)` | Propagates NFS close-time `ENOSPC`/`EDQUOT`/`EIO`; never double-closes | `O_EXCL \| O_NOFOLLOW` refuses pre-existing files and symlinks | Unix: `into_raw_fd()`, `libc::fsync(fd)`, and explicit single `libc::close(fd) == 0`—never relies on `File::drop`, which discards NFS `close(2)` flush errors. Windows: `CreateFileW` / `OpenOptions` with `FlushFileBuffers` | `fs.openSync(O_WRONLY \| O_CREAT \| O_EXCL \| O_NOFOLLOW, 0o664)`, full `writeSync` loop, `fsyncSync`, and single `closeSync` (throws `close(2)` errors; hits macOS `F_FULLFSYNC` latency boundary below) |
| 3 | Bounded non-blocking regular-file read (`_read_regular_file`, `_win_read_regular_file`) | `open(O_RDONLY \| O_NOFOLLOW \| O_CLOEXEC \| O_NONBLOCK)` → `fstat` (`S_ISREG`, `st_size <= 65_536`) → bounded `read` → `close` | `CreateFileW(GENERIC_READ, SHARE_READ\|WRITE\|DELETE, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT \| FILE_FLAG_BACKUP_SEMANTICS)` → `GetFileInformationByHandle` → reject `0x400 \| 0x10` → bounded `ReadFile` → `CloseHandle` | `ENOENT` re-raised; `{ELOOP, EMLINK (FreeBSD), EFTYPE (NetBSD), ENOTDIR, EISDIR}` → `"invalid"`; `> 65_536` bytes → `"oversized"`; `EACCES`/`EIO`/`ESTALE`/`EMFILE` propagate | Never follows symlinks, NTFS junctions, or reparse points; `O_NONBLOCK` and `S_ISREG` prevent hanging on FIFOs or device nodes | Unix: `libc::open`, `libc::fstat`, bounded `libc::read`, and `libc::close`. Windows: `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT \| FILE_FLAG_BACKUP_SEMANTICS`, `GetFileInformationByHandle`, and `\\?\` paths | POSIX: `fs.openSync(O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK)`, `fstatSync`, bounded `readSync`, and `closeSync`. **Windows boundary:** pure Node lacks `FILE_FLAG_OPEN_REPARSE_POINT \| FILE_FLAG_BACKUP_SEMANTICS`; pre-checks `lstatSync` (`isSymbolicLink`, `isFile`, `size <= 65_536`) before `openSync(O_RDONLY)` (documented TOCTOU boundary) |
| 4 | Symlink and reparse-point check (`_is_symlink_or_reparse_point`) | `S_ISLNK(st.st_mode)` | `S_ISLNK(st_mode)` or `bool(st_reparse_tag)` or `(st_file_attributes & 0x400) != 0` | Pure check on stat metadata | Catches POSIX symlinks, Windows symlinks, NTFS junctions, and all reparse points | Unix: `meta.file_type().is_symlink()`. Windows: `is_symlink() \|\| (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0` | `st.isSymbolicLink()`. **Windows boundary:** Node `fs.Stats` omits `dwFileAttributes`/`st_reparse_tag`, so non-symlink/non-mount-point reparse tags are invisible in pure Node |
| 5 | Directory create/remove/unlink (`mkdir`, `rmdir`, `unlink`) | `mkdir(..., 0o775)` (umask-masked), `rmdir`, `unlink` | `mkdir`, `rmdir` (treats Win32 `ERROR_DIR_NOT_EMPTY = 145` as non-empty), `unlink` | Wrapped in `_retry_win_permission` where required; never removes non-empty unrelated directories | Operates on validated non-symlink target paths | Unix: `DirBuilderExt::mode(0o775)` (`std::fs::create_dir` uses `0o777`), `fs::remove_dir`, `fs::remove_file`. Windows: checks raw error `145` | `fs.mkdirSync(p, { mode: 0o775 })`, `fs.rmdirSync(p)`, `fs.unlinkSync(p)` |
| 6 | Directory listing and access check (`lstat`, `listdir`, `scandir`, `access`) | Non-following `lstat`, streaming `scandir` (Rule 5 64-entry cap), `access(W_OK \| X_OK)` | Same. If the open for `lstat` is denied, CPython reads the entry in the parent directory, and `st_ino` is `0` (unknown) | Suppresses transient `ENOENT` during streaming scans | Never dereferences symlinks when scanning | `fs::symlink_metadata`, streaming `fs::read_dir`, Unix `libc::access(W_OK \| X_OK)`. Windows `lstat`: the same open as `symlink_metadata`, plus `GetFileInformationByHandle` for the volume serial number and file index, which std hides; both are `0` (unknown) if the open is denied | `fs.lstatSync` with `bigint`, because a file ID on NTFS can exceed 2^53. If the open is denied, libuv 1.50 and newer takes the file ID from the entry in the parent directory, and older ones fail. Streaming `fs.opendirSync` (`scanDir`), `fs.readdirSync` (`readdir`), `fs.accessSync(W_OK \| X_OK)` |
| 7 | File and directory `fsync` (`_fsync_if_supported`, `_fsync_dir_if_supported`, `_win_flush_file_buffers`) | `os.fsync(fd)`; directory flush opens `O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC` and flushes `dir_fd` | `FlushFileBuffers` on file handle; directory `fsync` is a no-op returning `true` | POSIX suppresses only `{EINVAL, ENOTSUP, EOPNOTSUPP, ENOSYS}` (plus `EISDIR` on dir open; `ENOENT` on dir open returns `false`). Win32 suppresses only `{1, 50}`. Propagates `EIO`, `ESTALE`, `ENOSPC`, `EDQUOT`, `EBADF`, `EACCES`, `EROFS` | Dir flush uses `O_DIRECTORY \| O_NOFOLLOW` (`ELOOP` propagates) | Unix: calls `libc::fsync(fd)` directly—avoids `File::sync_all()` (`F_FULLFSYNC` on macOS) and `File::sync_data()` (`fdatasync(2)` on Linux). Windows: `FlushFileBuffers` | `fs.fsyncSync(fd)` and POSIX `O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW` directory flush. **macOS latency boundary:** libuv routes both `fsyncSync` and `fdatasyncSync` through `fcntl(F_FULLFSYNC)` (~10–40 ms per call) |
| 8 | Windows sharing-violation retry (`_retry_win_permission`) | No-op (executes `op()` once) | Retries `PermissionError` (`EACCES`, Win32 `5`/`32`) up to 1.0 s deadline, sleeping 10 ms | Re-raises on timeout or non-permission error | N/A | `#[cfg(windows)]` retry on `PermissionDenied` or raw `5`, `32` (1.0 s deadline, 10 ms sleep) | `retryWinPermissionGen` retries on `EACCES \| EPERM \| EBUSY` (libuv maps `ERROR_SHARING_VIOLATION` to `EBUSY`) up to 1.0 s. Between attempts, the synchronous API blocks the thread and the asynchronous API waits for a `setTimeout` that an `AbortSignal` ends |
| 9 | Linux SMB detection and transient `ENOTDIR` recheck (`_linux_statfs_magic`, `_is_linux_smb_filesystem`, `_lstat_dir_or_recheck_smb`, `_require_real_dir`) | Linux: `statfs` magic of `path.parent` (fallback `path`) in `{0x517B, 0xFF534D42, 0xFE534D42}`; retries `ENOTDIR` or non-symlink non-dir up to 3 times (10 ms and parent revalidation) on Linux SMB; `EIO` classified transient and `.__smb*` classified silly-rename | Disabled (`false`); single `lstat` | Max 3 retries (~30 ms) only on Linux SMB non-symlink anomalies | Fails **immediately** (0 retries) on symlinks and Windows reparse points; checking `path.parent` first avoids dereferencing a symlink at `path` | Linux: `libc::statfs` (`(st.f_type as u64) & 0xFFFF_FFFF`) and 4-attempt `symlink_metadata` loop | Linux: the low 32 bits of `fs.statfsSync(parent, { bigint: true }).type` and 4-attempt `lstatSync` loop (sync and async) |
| 10 | Verified local-only filesystem gate (`_is_verified_local_filesystem`, `_linux_mount_id`, `_linux_mount_fstype`) | **Linux:** both `statfs` magic in 11 local magics AND `/proc/self/mountinfo` `fstype` (resolved via `O_PATH` and `/proc/self/fdinfo/<fd>` `mnt_id`, strict `\n` split) in 13 local fstypes. **macOS:** `statfs64` `f_flags & MNT_LOCAL (0x1000)` AND `f_fstypename` in `{apfs, hfs, ufs, msdos, exfat, tmpfs}` | `_win_drive_root` rejects UNC (`\\`, `//`, `\\?\UNC\`, `\\.\UNC\`) and verifies `GetDriveTypeW(root) == DRIVE_FIXED (3)` | Any error or unrecognized type fails closed to `false` | `O_PATH` opens path reference without read permission | Linux: `libc::statfs`, `libc::open(O_PATH \| O_CLOEXEC)`, `/proc/self/fdinfo/<fd>`, and `/proc/self/mountinfo`. macOS: `libc::statfs`. Windows: `GetDriveTypeW` | **Linux:** the low 32 bits of `fs.statfsSync().type`, `O_RDONLY \| O_NONBLOCK` (Node `fs.constants` lacks `O_PATH`), `/proc/self/fdinfo/<fd>` `mnt_id`, and `/proc/self/mountinfo`. **macOS:** `/bin/df -P -l -- <path>` (verifying `MNT_LOCAL` and `st.dev` match) cross-checked with `/sbin/mount` (`local` flag and `fstype` allow-list). **Windows:** fails closed to `false` (no `GetDriveTypeW`; Windows never qualifies for Rule 6.2) |
| 11 | Non-local cache revalidation and no-follow touch (`_revalidate_parent_dir`, `_drop_stale_dir_cache`, `_touch_dir_nofollow`, `_touch_owner_file_best_effort`) | No-op if verified local; else on Linux `utime(parent, None)` and `_touch_dir_nofollow` on children, plus `listdir(parent)` on all OSes. `_touch_dir_nofollow` uses `lstat` and `utimensat(..., NULL, AT_SYMLINK_NOFOLLOW)` | No-op if verified local; else `listdir(parent)`. Touch uses `lstat` and `utime(..., None)` | Best-effort (suppresses `OSError`); `_touch_dir_nofollow` returns `false` on `ENOENT`/`ENOTDIR`/`ELOOP`/`EMLINK`/`EFTYPE`, re-checks `lstat` on `EACCES`/`EPERM`/`EROFS` | Refuses symlinks and reparse points via `lstat` and `AT_SYMLINK_NOFOLLOW` | Unix: `libc::utimensat(AT_FDCWD, c_path, NULL, AT_SYMLINK_NOFOLLOW)` and drain `fs::read_dir`. Windows: `CreateFileW(FILE_WRITE_ATTRIBUTES, OPEN_REPARSE_POINT \| BACKUP_SEMANTICS)` and `SetFileTime` | `fs.lutimesSync`, `fs.utimesSync`, and `fs.readdirSync`. **POSIX boundary:** Node passes timestamps from the clock of the client instead of `NULL`/`UTIME_NOW` (best-effort errors suppressed). On a network file system, that clock must be within the 300 s retention of the server's clock. Otherwise stage directories are pruned early and waiters stage again, which has no effect on safety |
| 12 | Sticky parent, Linux `overflowuid`, and ACL safety gates (`_parent_is_sticky`, `_linux_overflow_uid`, `listxattr`) | `stat(parent).st_mode & S_ISVTX` and `/proc/sys/kernel/overflowuid` gate dead-owner reclaim denial on sticky parents; `listxattr(..., follow_symlinks=False)` suppresses fail-fast `EACCES` in `_locktmp_shuts_out_holder()` when POSIX/NFSv4 ACL xattrs grant access | `false` / `None` / empty | `OSError` suppressed conservatively (`_parent_is_sticky` → `false`, `_linux_overflow_uid` → `None`, `listxattr` → empty) | `listxattr` does not follow symlinks | `metadata().mode() & S_ISVTX`, `/proc/sys/kernel/overflowuid`, `libc::llistxattr` or `listxattr(..., XATTR_NOFOLLOW)` | `(fs.statSync(parent).mode & 0o1000) !== 0` and `/proc/sys/kernel/overflowuid`. **POSIX ACL boundary:** pure Node lacks `llistxattr`, causing conservative `EACCES` on ACL-only cross-user `.locktmp/` directories |
| 13 | Windows paths longer than `MAX_PATH` (260 characters) | Not applicable | What counts is the longest path below the parent, `.<name>.locktmp/stage-<token>/owner-<token>.json`. Python passes paths unchanged to `os.*` and `CreateFileW`, so a longer one needs the system setting `LongPathsEnabled` or a `\\?\` path from the caller | Without either, the first call that meets the limit fails and nothing is locked | A `\\?\` path names the same file and does not resolve a final symlink | `normalize_win_verbatim_str` in `rust/src/fs.rs` converts absolute paths to `\\?\` (or `\\?\UNC\`) before `MoveFileExW`, `CreateFileW`, and directory calls. Works with any system setting | `node:fs` converts long absolute paths to `\\?\` itself. Works with any system setting |

## Layer 2 Process and Host Identity Primitives (`_liveness.py`)

| # | Operation / Python Symbol | POSIX (Linux and macOS) Semantics | Windows Semantics | Failure and Caching Policy | Rust (`libc` and `windows-sys`) Mapping | TypeScript (`typescript/src/{fs,liveness}.ts`, pure Node.js `>= 20`) Mapping and Boundaries |
| --- | --- | --- | --- | --- | --- | --- |
| 14 | Fork-generation invalidation (`_on_fork_in_child`, `os.register_at_fork`) | `after_in_child` increments fork generation and clears identity cache; paired with `getpid()` check against C `fork()` | Not applicable | Always active | `libc::pthread_atfork(None, None, Some(on_fork_child))` registered once (an `AtomicBool`, set after the registration) and performing only async-signal-safe `FORK_GEN.fetch_add(1, Ordering::Release)`, paired with `ForkSafe<T>` keyed by `(fork_gen, pid)` | No POSIX `fork(2)` in JS; caches identity per `(ops, process.pid, platform)` and serializes concurrent in-process async releases per canonical lock path via `releaseQueues` |
| 15 | Live local hostname (`_local_host`) | Live `uname().nodename` (never cached) | Live `socket.gethostname()` (mixed-case untruncated DNS host label—not 15-char uppercase NetBIOS `GetComputerNameW` and not FQDN; never cached) | Empty or invalid text → writer emits `"(none)"`; reader returns `unknown` | Unix: `libc::uname`. Windows: `GetComputerNameExW(ComputerNamePhysicalDnsHostname)` | `os.hostname()` (live `gethostname(2)` / `GetHostNameW`) |
| 16 | Live platform `machine_id` (`_platform_machine_id`, `_local_machine_id`) | **Linux:** `/etc/machine-id` (fallback `/var/lib/dbus/machine-id` if missing, malformed, or all zeros). **macOS:** `gethostuuid(buf[16], timespec{1, 0})` formatted uppercase hyphenated. Hashed via Layer 0 HMAC-SHA256; **never cached** | `HKLM\SOFTWARE\Microsoft\Cryptography` `MachineGuid` via `KEY_READ \| KEY_WOW64_64KEY` (`REG_SZ`, strip trailing NULs and surrounding ASCII whitespace, preserve case, UTF-8); **never cached** | Missing or unreadable → `None` (all-zero additionally rejected on Linux and macOS; fail-closed) | Linux: `fs::read`. macOS: `libc::gethostuuid`. Windows: `RegOpenKeyExW(KEY_READ \| KEY_WOW64_64KEY)` and `RegQueryValueExW` | **Linux:** live `fs.readFileSync` on `/etc/machine-id` and `/var/lib/dbus/machine-id`. **macOS:** live `/usr/sbin/ioreg -d2 -c IOPlatformExpertDevice -k IOPlatformUUID` (validates UUID, rejects all-zero). **Windows:** `%SystemRoot%\System32\reg.exe query HKLM\SOFTWARE\Microsoft\Cryptography /v MachineGuid /reg:64`, normalized via `normalizeWindowsMachineId` and read once per acquire; liveness probes on Windows never start a subprocess. All hashed with Layer 0 HMAC-SHA256 |
| 17 | Authentic `boot_id` and boot time (`_linux_boot_id_is_authentic`, `_local_boot_id`, `_get_current_boot_time_utc`) | **Linux:** `boot_id` verified `S_ISREG`, `st_dev == stat("/proc").st_dev`, and not covered in `/proc/self/mountinfo`; live `/proc/stat` `btime`. **macOS:** `sysctlbyname("kern.bootsessionuuid")` (fallback `boot:<sec>`), `sysctlbyname("kern.boottime")` | `"boot:<floor(now - GetTickCount64()/1000)>"`; boot time `now - GetTickCount64()/1000` | `boot_id` cached per process; `boot_time` read live; any bind-mount or error → `None` | Linux: `symlink_metadata`, `/proc/self/mountinfo`, `/proc/stat`. macOS: `libc::sysctlbyname`. Windows: `GetTickCount64()` | **Linux:** pure `node:fs` (`lstatSync`, `/proc/self/mountinfo`, `/proc/stat`). **macOS:** `/usr/sbin/sysctl -n kern.bootsessionuuid` (fallback `boot:<floor(boottime)>`) and `/usr/sbin/sysctl -n kern.boottime`. **Windows:** `boot:<floor(Date.now()/1000 - os.uptime())>` and `Date.now()/1000 - os.uptime()` |
| 18 | Linux `/proc` own-PID-namespace, `pidns`, and `timens` (`_procfs_is_own_pidns`, `_local_pidns`, `_local_timens`) | `/proc/self/status` `NStgid:` (strict `\n` split, fallback `readlink("/proc/self")`); `readlink("/proc/self/ns/pid")`; `readlink("/proc/thread-self/ns/time")` falling back to `/proc/self/ns/time` **only on `ENOENT`** (both `ENOENT` → `_TIMENS_UNSUPPORTED`, `EACCES` → `None`) | `None` | `ENOENT` vs `EACCES` distinction on `timens` is normative (`XF-LIV-01`) | Linux: `libc::open`, `read`, and `fs::read_link` checking `ErrorKind::NotFound` | Linux: `fs.openSync`/`readSync` and `fs.readlinkSync` checking `err.code === "ENOENT"` (full parity in pure Node) |
| 19 | Lazy PID probe (`_platform_pid_info`, `_pid_identity`) | **Linux:** own `/proc` → `/proc/<pid>/stat` (skip `SC_CLK_TCK` and `btime` when `need_create_time=False`); `ENOENT` falls through to `kill(pid, 0)` (`hidepid=2` safe). **macOS:** `proc_pidinfo(pid, PROC_PIDTBSDINFO)` (`SZOMB` → dead, else `pbi_start_tvsec/tvusec`; fallback `kill(pid, 0)`). Calls Layer 0 `_evaluate_pid_probe` | **Never `kill(pid, 0)`:** `OpenProcess(QUERY_LIMITED_INFO \| SYNCHRONIZE)` (retry `QUERY_LIMITED_INFO` on `ACCESS_DENIED`), `WaitForSingleObject(h, 0) == WAIT_OBJECT_0` (`STILL_ACTIVE=259` safe), `GetExitCodeProcess != 259`, `GetProcessTimes`, `CloseHandle` | `ERROR_INVALID_PARAMETER (87)` → `dead`; `EPERM` or `ERROR_ACCESS_DENIED` → `alive`/`unverified`; ambiguous errors → `None` (`unknown`) | Linux: `/proc/<pid>/stat`, `libc::sysconf(_SC_CLK_TCK)`, `libc::kill`. macOS: `libc::proc_pidinfo` (`libc::proc_bsdinfo`), `libc::kill`. Windows: Win32 process handle APIs | **Linux:** `/proc/<pid>/stat` (cached `getconf CLK_TCK` and `/proc/stat` `btime` only when `needCreateTime` is true) falling back to `process.kill(pid, 0)`. **macOS:** `/bin/ps -p <pid> -o state=,lstart=` (`TZ=UTC`, `LC_ALL=C`; `Z*` → dead, parses start time), falling back to `process.kill(pid, 0)`; a waiting acquire probes the same holder at most once per second. **Windows fail-closed boundary:** pure Node lacks `OpenProcess`/`WaitForSingleObject`/`GetProcessTimes` and respects `XF-LIV-06` (never calls `process.kill(pid, 0)` on Windows), so every holder is `unknown` and records have no `create_time` |

## Lock Paths That Are Not Unicode Text

The final name of a lock path must be Unicode text (`XF-NAM-01`). The names of its parent
directories need not be:

- **Linux:** Python and Rust accept parent directories whose names are not valid UTF-8.
  Node.js has only text for paths, so TypeScript cannot name a lock there, and it refuses a
  relative lock path if the working directory cannot be named as text.
- **Windows:** Rust refuses a path with an unpaired surrogate anywhere. So does TypeScript,
  on every system, because Node.js would put U+FFFD in its place.

## Lock Paths on Windows

For the same path and working directory, all implementations use the same lock, with these
exceptions:

- TypeScript refuses a path like `D:name` while the working directory is on another drive.
  Python and Rust take it relative to the working directory of drive `D:`.
- Windows does not resolve `.` or empty components in a path that starts with `\\?\`.
  Python removes them (`\\?\C:\dir\.\app.lock` becomes `\\?\C:\dir\app.lock`). Rust and
  TypeScript pass them on, so they do not find the same lock there.
- Python takes a repeated separator before or in a share for one: `\\server\\share\name`
  becomes `\\server\share\name`, and `\\server\\name` is refused as a bare share.
  Rust and TypeScript leave both paths to Windows.

All refuse a path or a working directory on a drive that is not a letter from A to Z,
such as `1:\name`, and a bare `\\server`, which names no share.
A `:` after a leading separator belongs to a name, not to a drive: `\:\name` is a rooted
path.
The final name cannot contain `:` on any system (`XF-NAM-02`), so all refuse
`C:\dir\x.lock::$INDEX_ALLOCATION` and `C:\dir\NUL:`.

## Text from `/proc`

On Linux, all implementations read `/proc/<pid>/stat`, `/proc/self/status`,
`/proc/self/fdinfo/<fd>`, `/proc/stat` and `/proc/self/mountinfo` by one grammar.
It takes what a kernel writes.
Anything else makes the value unknown, which never proves a holder dead.

- Only LF ends a line.
- One or more ASCII spaces and tabs separate two fields.
  No other character does, such as CR or a no-break space.
  In `mountinfo`, exactly one space separates two fields.
- A number is `0|[1-9][0-9]*` in ASCII digits, at most `2^64 - 1`: it has no sign,
  underscore, or leading zero.
- `btime` is a number of at most 15 digits, as in `boot:<seconds>` [`XF-LIV-01`].
- In `/proc/<pid>/stat`, the fields after the command name begin after the last `)`.
- In `mountinfo`, the first line with the wanted mount ID decides.
  If that line names no filesystem type, the type is unknown.

## Interrupted System Calls (`EINTR`)

One rule covers every Layer 1 system call in every implementation.

- A call other than `close` that fails with `EINTR` is issued again at once with the same
  arguments, without a limit, until it returns anything else.
  Only that final result is classified.
- `close` is issued exactly once.
  `EINTR` from `close` means the descriptor is closed and the call succeeded.
  It is never issued again and never reported.
- An interrupted call may already have taken effect.
  The repeat then fails with a different error (`ENOENT` for `rename`, `rmdir`, and
  `unlink`; `EEXIST` for `mkdir` and an exclusive `open`), and that error takes the normal
  path: the publish lost-reply check [`XF-PUB-02`], the retire receipt check (spec section
  3.3 step 6), re-staging after `EEXIST`, or the suppressed `ENOENT` of cleanup.
  Both protocol renames are safe to repeat because their source name exists once: after the
  rename has been applied the source is gone, so a repeat changes nothing.
- One case cannot be told apart.
  In the degraded direct-`unlink` release [`XF-RET-02`], an `unlink` that was applied and
  then interrupted reports the lock as already retired (`false`).
  The lock is released either way.

| Language | Where the rule lives |
| --- | --- |
| Python | `_fs._retry_eintr` around every Layer 1 call and `_fs._close` for `close` |
| Rust | `EintrRetry` around the `FsOps` in use, `retry_eintr` at the raw `open` and `fsync` calls, and the `close` rule in `checked_close_guard` |
| TypeScript | `withEintrRetry` around `FsOps` (libuv already repeats every request except `read` and `close`) |

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
