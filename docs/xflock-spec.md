# xflock Wire and Interoperability Specification

Last updated: 2026-12-28\
Human oversight: Joshua Levy ([github.com/jlevy](https://github.com/jlevy),
[x.com/ojoshe](https://x.com/ojoshe))\
Model credit: Neon, with review by Fable 5.2 and Astra 6.3

This document is the language-neutral wire and interoperability specification for
`xflock` (`f02`). Independent implementations in Python, Rust, TypeScript, Go, or other
languages that conform to this specification interoperate safely on shared lock paths.
For lock selection, operational boundaries, and operator recovery, see
[`xflock-reference.md`](xflock-reference.md); for the first-principles walkthrough of
protocol design forks and layout alternatives, see
[`xflock-design.md`](xflock-design.md); and for non-normative CPython, Rust, and
TypeScript implementation notes and the verification boundary, see
[`xflock-notes.md`](xflock-notes.md).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and
**MAY** in this document are to be interpreted as described in RFC 2119.
Normative requirements carry stable inline identifiers (`[XF-...]`) traced directly to
the language-neutral conformance suite (`conformance/`).

## 1. On-Disk Layout, Paths, and Naming Grammar

For a lock at `<parent>/<name>` (`<lock>`):

- **`<lock>/held/` (the held-lock directory) [`XF-LAY-01`]:** Present while the lock is
  held and contains one regular owner file `<lock>/held/owner-<token>.json`. An absent or
  **empty** `<lock>/held/` directory is an explicit unlocked or in-transition state.
- **`<lock>/` (the lock container directory) [`XF-LAY-02`]:** Persistent container
  directory at `<parent>/<name>/` holding both `<lock>/held/` and all protocol
  administration entries on the same filesystem, with no sibling sidecar directory in
  `<parent>`. A writer creates `<lock>/` when it is missing, and **implementations MUST
  NOT remove `<lock>/`** during acquire, release, rollback, timeout, or pruning: this one
  container directory remains at the lock path until an operator removes it offline when
  no process uses the lock (via `clean_xflock` / `xflock clean`; because cleanup lists
  `<lock>/`, run it strictly offline on Linux SMB mounts per [`XF-INS-05`]).
  `<lock>/` contains six protocol-owned entry types:
  - **`.xflock-f02`:** Immutable 0-byte regular file marking an initialized `f02`
    container ([`XF-LAY-05`]).
  - **`held/owner-<token>.json`:** Active held-lock directory published atomically from
    `stage-<token>/`.
  - **`stage-<token>/owner-<token>.json`:** Pre-populated staging directory published
    into `<lock>/held/` by one same-directory atomic rename.
  - **`retire-<attempt_id>.json`:** Per-attempt retirement receipt moved atomically out
    of `<lock>/held/`, then unlinked immediately; crash leftovers age out under
    [Section 3.4](#34-bounded-container-pruning).
  - **`clean-<id>/`:** Used only when pruning an expired `stage-<token>/` directory
    (same-directory detach-first rename before unlinking `owner-<token>.json` so a paused
    acquirer cannot publish an emptied staging directory).
  - **`.init-<token>`:** Transient 0-byte regular sentinel created during non-Linux-SMB
    first-time initialization before atomic rename to `.xflock-f02`; crash leftovers age
    out under [Section 3.4](#34-bounded-container-pruning).
- **Recommended permissions [`XF-LAY-04`]:** Writers SHOULD create regular protocol files
  (`owner-<token>.json`, `.xflock-f02`, `.init-<token>`) with mode `0o664`
  (umask-masked) and directories (`<lock>/`, `stage-<token>/`) with mode `0o775`
  (umask-masked; never world-writable `0o777`).
- **Ignored foreign entries in `<lock>/` [`XF-LAY-03`]:** Once `<lock>/.xflock-f02`
  exists, any entry inside `<lock>/` not matching the six protocol patterns above
  (including NFS `.nfs*` silly-rename files or `.DS_Store`) is foreign and MUST NOT be
  modified, deleted, or treated as blocking acquisition or release. Foreign entries
  inside `<lock>/held/` still block acquisition and are reported on release
  ([Section 3.2](#32-inspection), [Section 3.3](#33-release-and-dead-owner-reclaim)).
- **Container marker and initialization [`XF-LAY-05`]:** `<lock>/.xflock-f02` is an
  immutable 0-byte regular non-symlink file verifying container identity and layout
  version on every acquire without listing `<lock>/`:
  - **Hot path:** Every acquire verifies `lstat(<lock>)` is a real non-symlink directory,
    runs Linux `XF-NAM-05` on `<lock>` and POSIX `XF-PUB-08` sticky-directory ownership,
    and verifies `lstat(<lock>/.xflock-f02)` is a **0-byte** regular non-symlink file. If
    `.xflock-f02` exists as a symlink, reparse point, directory, FIFO, non-regular entry,
    or non-empty file, acquire MUST fail immediately as `not_a_lock` ([`XF-LAY-06`])
    without entering initialization.
  - **Initialization (when `<lock>` is absent or `.xflock-f02` returns `ENOENT`):**
    1. If `<lock>` was absent, check [`XF-NAM-05`] on `<parent>` (or deepest existing
       ancestor when `make_parents=True`), create missing parents if requested, and
       create `<lock>/`. Skip `mkdir(<lock>)` if `<lock>` already existed so pre-created
       containers under read-only `<parent>` succeed. Then verify `lstat(<lock>)`,
       [`XF-NAM-05`] on `<lock>`, and [`XF-PUB-08`].
    2. **Linux SMB fast-init and unknown-mount gate ([`XF-INS-05`]):** On Linux, classify
       `<lock>` into confirmed SMB (`cifs`/`smb3`), non-SMB, or unknown (falling back to
       `statfs(<parent>)` ONLY when `lstat(<lock>)` reports `ENOENT`, `ENOTDIR`, or a
       symlink—NEVER when `statfs(<lock>)` fails on an existing non-symlink `<lock>`).
       - On confirmed **Linux SMB**, implementations MUST NOT call `listdir(<lock>/)`.
         Before creating `.xflock-f02`, check legacy `f01` sibling sidecar candidates via
         `lstat` only (`<parent>/.<name>.locktmp`, plus `<parent>/<name>.locktmp` when
         `<name>` begins with `.`): if any candidate is a real non-symlink directory
         without a valid 0-byte `.xflock-f02` marker, remove `<lock>/` if this call just
         created it and fail fast with `legacy_f01_lock` ([`XF-LAY-06`]). Otherwise create
         `<lock>/.xflock-f02` directly via `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`
         (0 bytes, mode `0o664`) and `close`, reconciling `EEXIST` with `lstat` verifying
         a 0-byte regular non-symlink file.
       - On an **unknown** Linux mount (`statfs` unavailable), implementations MUST NOT
         call `listdir(<lock>/)`. If this call created `<lock>/` (`mkdir` succeeded),
         create `<lock>/.xflock-f02` directly as above; if `<lock>/` already existed, fail
         with an operational I/O error (`EIO`) without listing or writing into `<lock>/`.
    3. **All other filesystems (race-free 5-step initialization):**
       a. List `<lock>/`: if `.xflock-f02` is present, verify a 0-byte regular non-symlink
          file via `lstat` and enter the fast path; if any `owner-<token>.json` is present,
          fail fast as `legacy_f01_lock` ([`XF-LAY-06`]); verify every other entry
          matches `^\.init-(<TOKEN>)$` and is a 0-byte regular non-symlink file
          (re-checking `.xflock-f02` and re-listing boundedly on `ENOENT`/`ESTALE`),
          otherwise fail fast as `not_a_lock` ([`XF-LAY-06`]) without writing a byte.
       b. Create `<lock>/.init-<token>` via `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`
          (0 bytes, mode `0o664`) and `close`.
       c. Re-list `<lock>/` once: check for `.xflock-f02` **first**—if present as a
          0-byte regular non-symlink file (a racing peer finished initialization), unlink own
          `.init-<token>` (suppressing `ENOENT`) and enter the fast path. Otherwise
          verify all entries are 0-byte regular non-symlink `.init-<TOKEN>` files
          (re-checking on `ENOENT`/`ESTALE`); if `owner-<token>.json` or any foreign
          entry appeared, unlink own `.init-<token>` (suppressing `ENOENT`) and fail
          fast ([`XF-LAY-06`]).
       d. Atomically `rename(<lock>/.init-<token>, <lock>/.xflock-f02)` (wrapped in
          bounded Windows sharing-violation retries; pre-checking symlink refusal where
          the OS rename replaces). On `EEXIST` or `ENOENT`, unlink own `.init-<token>`
          (suppressing `ENOENT`) and verify `<lock>/.xflock-f02` is a 0-byte regular
          non-symlink file.
  - **Implementations MUST NOT remove `.xflock-f02`** during acquire, release, rollback,
    timeout, or pruning.
- **Fail-fast invalid container and legacy `f01` refusal [`XF-LAY-06`]:** Off Linux SMB,
  finding an `owner-<token>.json` entry directly inside `<lock>/` without `.xflock-f02`
  (the legacy `f01` layout, which cannot share locks with `f02`) MUST fail acquire
  immediately with structured reason `legacy_f01_lock` (and `record_token` extracted from
  the filename) without reading or removing the file; on confirmed Linux SMB, finding an
  unmarked legacy `f01` sibling `.locktmp` sidecar directory during first-time
  initialization MUST likewise fail immediately with `legacy_f01_lock` via `lstat` only;
  finding any other non-empty foreign entry without `.xflock-f02` (or a non-regular or
  non-empty `.xflock-f02`) MUST fail acquire immediately with structured reason
  `not_a_lock` without writing into `<lock>/`. When standalone `release_xflock(path,
  token)` finds `<lock>/held` absent, `<lock>/.xflock-f02` absent, and a regular
  non-symlink `<lock>/owner-<token>.json` present, it MUST fail with `legacy_f01_lock`
  instead of returning `false`.
- **Recommended `.gitignore` entry:** Name lock paths `*.lock` and ignore:

```gitignore
# xflock lock directories
*.lock/
```

### Strict Token Grammar and Timestamp Extraction

Every `<token>`, `<attempt_id>`, and `<id>` MUST match the normative regex
[`XF-TOK-01`]:

```text
^[0-9]{8}T[0-9]{6}Z-[0-9]{6}-[0-9a-z]{1,24}$
```

This represents `<YYYYMMDD>T<HHMMSS>Z-<ffffff>-<base36>`: a fixed-width UTC timestamp
with 6-digit fractional microseconds followed by a lowercase base36 random suffix
(lowercase alphanumeric outside `T` and `Z`, safe on case-insensitive APFS and NTFS).

- **Entropy and length [`XF-TOK-03`]:** Writers SHOULD generate at least 96 bits of
  cryptographic entropy in `<base36>` (producing tokens of at most 43 bytes).
  Readers MUST accept any token matching the regex above (up to 48 bytes, keeping
  `retire-<id>.json` at most 60 bytes) [`XF-TOK-01`].
- **Recognized protocol filenames [`XF-TOK-01`]:**
  - Inside `<lock>/held/` and `stage-<token>/`: `^owner-(<TOKEN>)\.json$`
  - Inside `<lock>/`: `^\.xflock-f02$`, `^\.init-(<TOKEN>)$`, `^held$`,
    `^stage-(<TOKEN>)$`, `^retire-(<TOKEN>)\.json$`, and `^clean-(<TOKEN>)$`
- **UTC timestamp extraction [`XF-TOK-02`]:** To extract `token_utc_time` (required by
  [Section 4](#4-conservative-process-liveness-contract)), readers MUST parse the
  leading `<YYYYMMDD>T<HHMMSS>Z-<ffffff>` prefix as a valid UTC calendar date and time
  in Unix seconds. Impossible calendar values (such as month `13`, day `32`, or second
  `60`) MUST be treated as unparsable and MUST fail closed to `unknown` for time-gated
  checks.

### Path Anchoring and Name Validation

Before performing filesystem mutations, implementations MUST validate the lock path:

1. [`XF-NAM-04`] Reject empty paths and raw trailing `.` or `..` components before
   normalization.
2. [`XF-NAM-04`] Anchor relative paths against the working directory at call time
   without dereferencing a final symlink, so later working-directory changes cannot
   strand release and a symlink at `<lock>` fails as not a directory.
   On Windows, reject a path that depends on the current drive or on the working directory
   of a drive (`\name`, `C:name`). The anchored path must be absolute, have a `:` only after
   the ASCII letter of its drive (`C:\dir`, `\\?\C:\dir`), and not start with `\\.\` (the
   name of a device).
3. [`XF-NAM-02`] On every system, reject a `<name>` that does not match
   `^[A-Za-z0-9._][A-Za-z0-9._-]{0,127}$`, that ends with `.`, or whose part before the
   first `.` is, in any ASCII letter case, a Windows device name: `CON`, `PRN`, `AUX`,
   `NUL`, `COM1`–`COM9`, or `LPT1`–`LPT9`.
   This small alphabet means the same thing on every system and file server.
   Callers **SHOULD NOT** place lock names differing only in ASCII case in the same
   directory (they alias on case-insensitive APFS, NTFS, and SMB volumes).
   No other rule applies to parent components.
4. [`XF-NAM-05`] On Linux, refuse to acquire a lock on a FUSE mount (`statfs` type
   `FUSE_SUPER_MAGIC`, `0x65735546`) with `ENOTSUP` (`Unsupported` in Rust). That magic
   covers userspace FUSE mounts (`gcsfuse`, `s3fs`, `rclone mount`, `sshfs`), `virtiofs`
   host-folder shares, and rootless container `fuse-overlayfs`.
   Check the verified non-symlink `<lock>/` directory itself on **every** acquire (so a
   FUSE mount mounted directly at `<lock>` or a pre-existing `<lock>/.xflock-f02` on FUSE
   is always refused). When `<lock>` does not yet exist, check `<parent>` (or the deepest
   existing ancestor when `make_parents=True`) before creating any directory, and check
   `<lock>` again after creation.
   Release and read-only inspection do not enforce this check.
   Runtime refusal is a Linux-only best-effort guardrail; other unsupported mount types
   (macOS and Windows FUSE, `overlayfs` layered over FUSE, non-FUSE host-folder shares,
   `9p`, NFS `soft`/`softerr` mounts, and object-store gateways) remain unsupported
   without automatic detection (see
   [`xflock-reference.md`](xflock-reference.md#supported-planned-and-unsupported-filesystems)).

## 2. Owner Record

`owner-<token>.json` is the only record of the protocol [`XF-JSN-01`]. It is at most 4096
bytes long, and it is one flat JSON object in a smaller grammar:

- Every member is `"<name>":<value>`, and every value is a string, a number, or `null`.
- A name or a string is printable ASCII (`0x20` to `0x7E`) other than `"` and `\`, between
  double quotes. So it has no escape sequence.
- A number is `0`, or a digit from `1` to `9` followed by at most 15 digits.
- White space (space, tab, LF, CR) may stand between tokens, and before and after the
  object, as in JSON.
- Of a name that occurs twice, the last value counts, and no number that counts is above
  2^53 - 1.

```json
{"xflock":"f02","token":"20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n","host":"worker-01.example","pid":12345,"machine_id":"d37febb2c74b26b885fd490fa98c892c","boot_id":"550e8400-e29b-41d4-a716-446655440000","pidns":"pid:[4026531836]","timens":"time:[4026531834]","start":987654}
```

A writer writes every member below, each once. The order of the members and the white
space between them are free. A value that the writer does not know, or that does not fit
the form of its member, is written as `null`.

A reader checks the size and the grammar, reads the members (a JSON parser can, once the
grammar holds), and then checks each member below [`XF-JSN-03`]. If the file does not have
the grammar, or a member is missing or does not have its form, the record is
**unreadable**: the lock is held, and no reader ever reclaims it. An empty, truncated, or
oversized file is unreadable in the same way. So every reader judges every file alike.

| Member | Form | Meaning |
| --- | --- | --- |
| `xflock` | canonical format tag `^f(?:0[1-9]\|[1-9][0-9]{1,3})$` (`"f01"`–`"f09"`, `"f10"`–`"f9999"`) | Self-descriptive format tag of the record. This specification defines `"f02"`. |
| `token` | the token grammar of Section 1 | Equals `<token>` in the name of the file. |
| `host` | `[A-Za-z0-9._-]{1,255}` or `null` | Node name (`uname().nodename` on POSIX; `GetComputerNameExW(ComputerNamePhysicalDnsHostname)` on Windows). |
| `pid` | integer in `[1, 2^32 - 1]` | Process identifier. |
| `machine_id` | `[0-9a-f]{32}` or `null` | Keyed digest of the machine identifier (below). |
| `boot_id` | lowercase UUID `[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}` or `null` | Linux `/proc/sys/kernel/random/boot_id` (not if it is bind-mounted, [`XF-LIV-03`]); macOS `sysctl kern.bootsessionuuid`; `null` on Windows. |
| `pidns` | `pid:\[[0-9]{1,10}\]` or `null` | Linux `readlink("/proc/self/ns/pid")` when `/proc` belongs to the PID namespace of the writer (below); `null` elsewhere. |
| `timens` | `time:\[[0-9]{1,10}\]` or `null` | Linux `readlink("/proc/thread-self/ns/time")` (or `/proc/self/ns/time` on `ENOENT`); `null` elsewhere and on a kernel without time namespaces. |
| `start` | integer in `[0, 2^53 - 1]` or `null` | When the process started [`XF-JSN-04`]. Linux: field 22 (`starttime`) of `/proc/<pid>/stat`, in clock ticks since boot in the time namespace of the writer. macOS and Windows: milliseconds since 1970-01-01 UTC (`proc_pidinfo(PROC_PIDTBSDINFO)`; `GetProcessTimes`). `null` unless the writer read it from the kernel. |

`start` is compared only by a reader on the same host as the writer (Section 4), so its
unit is the unit of that system and the record does not name it.

### Versions

This specification defines wire format **`f02`** (self-contained container layout,
without legacy `f01` record reading). Starting from `f02`, every later format reads
records from `f02` through its own format tag, and no format needs to read records of a
later one [`XF-JSN-01`]:

- Format tags are self-descriptive strings matching `^f(?:0[1-9]|[1-9][0-9]{1,3})$`
  (`f01`–`f09`, `f10`–`f9999`) and increase monotonically (`f02`, `f03`, …, `f99`,
  `f100`, …, `f9999`). Any change to the members of the record or to their meaning
  advances to the next format tag.
- A reader looks at `xflock` before any other member. If it matches the canonical format
  grammar and its number is outside the supported range (`< 2`, such as legacy `f01`, or
  greater than the newest format the reader knows, such as `f03` read by an `f02`
  reader), the record is unreadable whatever its other members are, and the detail says
  `"unsupported lock format: <tag>"`.
- A reader of format `f(n)` (`n >= 2`) reads every record from `f02` through `f(n)`. The
  conformance vectors hold one example record of each supported format, and an example is
  never changed or removed.

The following stays fixed across `f02` and future record-only formats (`f03`, `f04`, …),
so two programs using different `f02+` record formats can share live mutual exclusion
during a two-phase rolling upgrade:

- the container directory `<lock>/`, its immutable marker `<lock>/.xflock-f02`, and
  atomic publication onto `<lock>/held/` by one same-directory rename (Section 3.1);
- the names `owner-<token>.json`, `.xflock-f02`, `.init-<token>`, `held`,
  `stage-<token>/`, `retire-<id>.json`, and `clean-<id>/`, and the token grammar;
- the record grammar above (at most 4096 bytes) and its `xflock` canonical format tag.

### Derived Values

- **`machine_id` derivation (normative) [`XF-JSN-05`]:** Strip surrounding ASCII
  whitespace from the raw platform identifier bytes and encode the first 32 lowercase
  hex digits of `HMAC-SHA256(key=identifier_bytes, msg=UTF8("xflock machine_id"))`.
  The domain string `"xflock machine_id"` is deliberately versionless so future format
  readers (`f03`, `f04`, …) compute the same `machine_id` digest when comparing against
  `f02` locks on the same host.
  - **Linux:** `/etc/machine-id`, falling through to `/var/lib/dbus/machine-id` if
    `/etc/machine-id` is missing, unreadable, malformed, uninitialized, or all zeros (32
    lowercase hex digits, not all zeros).
  - **macOS:** Hardware UUID (`gethostuuid()`, not all zeros) formatted as an uppercase
    hyphenated UUID (`XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`).
  - **Windows:** `MachineGuid` under `HKLM\SOFTWARE\Microsoft\Cryptography` (64-bit
    registry view, read as `REG_SZ`, stripping any trailing NULs and surrounding ASCII
    whitespace, preserving case verbatim, encoded as UTF-8).
  - **Test vectors:** `0123456789abcdef0123456789abcdef` →
    `d37febb2c74b26b885fd490fa98c892c`; `B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B` →
    `06358b6c00942a1718357409d607daa1`.
- **Linux `/proc` own-PID-namespace rule [`XF-JSN-09`]:** `/proc` matches the caller’s
  PID namespace only when `NStgid:` in `/proc/self/status` (split strictly on LF `\n`,
  never `\r` or Unicode line separators, so embedded line breaks in task names cannot
  forge fields) lists exactly one PID equal to the caller’s PID (falling back to
  `readlink("/proc/self")` matching the decimal PID string).
  Otherwise, writers MUST emit `pidns` and `start` as `null` and readers MUST classify
  owners as `unknown`.

## 3. Atomic State Transitions

All transitions MUST refuse symlinks, NTFS junctions, and reparse points at `<lock>/`,
`<lock>/held/`, `<lock>/.xflock-f02`, `<lock>/.init-<token>`, `stage-<token>/`,
`clean-<id>/`, and `owner-<token>.json`, and MUST verify regular-file type without
blocking before reading `owner-<token>.json` or `retire-<attempt_id>.json` (so planted
FIFOs or device nodes never hang callers) [`XF-PUB-03`].
A transition checks each path once, with `lstat`, before it uses it.
It does not check again for a path that is replaced in the meantime: whoever can write
`<lock>` or `<parent>` can also remove the lock, so such a check would protect nothing.

No rule of this specification compares inode numbers.
Two locks are told apart by the token in the name of the record, and an SMB client can
make up a new inode number for each answer.

### 3.1 Publish (Acquire)

0. **Container verification and initialization ([`XF-LAY-05`], [`XF-LAY-06`],
   [`XF-NAM-05`], [`XF-PUB-08`]):**
   - On POSIX, when `stat(<parent>)` (following symlinks on `<parent>`, resolving macOS
     `/tmp` → `/private/tmp`) reports a sticky, world-writable directory
     (`S_ISVTX | S_IWOTH`), every acquire MUST verify **before** creating any file or
     stage inside `<lock>/` that `lstat(<lock>).st_uid` equals `geteuid()` or
     `stat(<parent>).st_uid` [`XF-PUB-08`]. If it does not, acquire MUST fail
     immediately with a permission error (`EACCES` / `PermissionError`).
   - Verify `<lock>/` and `<lock>/.xflock-f02` via [`XF-LAY-05`], initializing `<lock>/`
     once if needed (failing fast under [`XF-LAY-06`] if `<lock>/` is a legacy `f01` lock
     or unrelated non-empty directory off Linux SMB, or if `.xflock-f02` is non-regular).
1. **Stage [`XF-PUB-01`]:** Create `<lock>/stage-<token>/` and write `owner-<token>.json`
   containing the complete `f02` JSON record.
   Writers SHOULD flush `owner-<token>.json` (and `stage-<token>/` on POSIX) to durable
   storage before committing whenever post-power-loss reboot recovery is required
   [`XF-PUB-04`].
2. **Commit [`XF-PUB-01`]:** Atomically execute same-directory
   `rename(<lock>/stage-<token>, <lock>/held)`.
   - **Success [`XF-PUB-05`]:** After a rename that reported success, the caller MUST set
     the timestamp of `<lock>/held/owner-<token>.json`, by path and without following a
     link.
     If the error says that no such file can be reached at that path (`ENOENT`, `ENOTDIR`,
     `ELOOP`, `ESTALE`), the caller has not acquired the lock: it removes `<lock>/held/`
     if it is empty, and continues with step 1 until its deadline.
     In every other case, also after another error of this call, it holds `<lock>` with
     `<token>`.
     The reason is that a server can hold the rename back while a holder prunes the stage
     and releases.
     Samba then moves the emptied directory to `<lock>/held/` and reports success.
     If an error or interruption occurs after commit before control returns to the caller,
     the caller SHOULD run bounded retirement of its exact `<token>`.
   - **Refused commit [`XF-PUB-02`]:** An error from the commit does not tell whether the
     rename was applied, because an NFS or SMB client can lose the reply.
     `stage-<token>` tells it: while it is still present in `<lock>/`, the caller has not
     acquired `<lock>`. So, whatever the error is:
     - If `stage-<token>` is present, the caller waits and repeats the `rename` until its
       deadline. It reports the error at once only if waiting cannot help: `<lock>` does
       not exist, this user may not write `<lock>` (on POSIX, according to `access`), or
       the disk is full (`ENOSPC`, `EDQUOT`).
     - If the `rename` reports `ENOENT` because `stage-<token>` is gone, the caller looks
       for a regular file `owner-<token>.json` in `<lock>/held/`. If it is there, the
       commit succeeded, and [`XF-PUB-05`] applies. If not, a pruner took the stage, and
       the caller continues with step 1.
     - A waiter that finds its own `<token>` in `<lock>/held/` MUST treat the commit as
       succeeded rather than stranding its own lock.
     - An acquirer that gives up (timeout, error, or interruption) MUST NOT assume that an
       attempted commit failed unless `stage-<token>` is still present; otherwise
       [`XF-PUB-05`] applies to `<token>` as if the commit had succeeded.
     To check for `stage-<token>`, it first refreshes any cached view of `<lock>/`, and
     then uses an operation on `stage-<token>` that a client does not answer from cached
     attributes, such as setting its timestamp.
     If either of the two fails, with whatever error, `stage-<token>` counts as gone.
   - **Empty `<lock>/held/` [`XF-PUB-06`]:** An empty non-symlink `<lock>/held/` is
     unlocked/in-transition.
     On local POSIX and NFS, `rename(stage-<token>, held)` atomically replaces it; on
     filesystems where renaming onto an existing empty directory fails (Windows NTFS, SMB
     on macOS), an acquirer observing an empty non-symlink `<lock>/held/` MAY remove it
     via `rmdir(<lock>/held)` and retry `rename`. Implementations MUST NOT remove
     non-empty unrelated directories.
   - **Dead-owner reclaim [`XF-PUB-07`]:** If automatic reclaim is enabled and
     [Section 4](#4-conservative-process-liveness-contract) proves the observed holder
     `dead`, the contender MAY retire the dead holder’s `<token>` via
     [Section 3.3](#33-release-and-dead-owner-reclaim) and retry `rename`.
   - **Timeout [`XF-PUB-07`]:** On timeout, implementations MUST NOT retire a live or
     unknown holder and MUST NOT write probe files or mutate non-empty lock directories.
     The error names the last refusal of the commit, except `ENOTEMPTY` and `EEXIST`,
     which are the usual answers while somebody holds the lock.
     If inspection clears an unlocked empty `<lock>/held/`, an implementation MAY attempt
     at most one post-deadline `rename` to claim it.

### 3.2 Inspection

Inspection classifies `<lock>/` and `<lock>/held/` without changing the contents of any
held lock [`XF-INS-01`].
On a filesystem not verified as local, a contending waiter may set the timestamps of
`<lock>/held/` and `<lock>/` to refresh a stale client view; a standalone read-only
inspection API (`inspect_xflock`) MUST NOT mutate the filesystem at all (no `mkdir`,
`rmdir`, `unlink`, `rename`, or `utime`, including revalidation on Linux SMB), and after
a `dead` liveness verdict SHOULD re-`lstat` `<lock>/held/owner-<token>.json` once
(retrying within bounded transition retries if gone) so a normal concurrent release is
not misreported as `dead`:

- **Container checks (`<lock>/` and `<lock>/.xflock-f02`) [`XF-INS-01`], [`XF-LAY-06`]:**
  - `<lock>` absent (`ENOENT`): unlocked.
  - `<lock>` symlink, reparse point, or non-directory: fail immediately as not a
    directory (`NotADirectoryError` on acquire, release, inspect, and clean).
  - `<lock>/.xflock-f02` exists and is not a 0-byte regular non-symlink file: invalid
    (`not_a_lock`).
  - `<lock>/.xflock-f02` absent (`ENOENT`):
    - On **Linux SMB** ([`XF-INS-05`]): MUST return `unlisted` without calling
      `listdir(<lock>/)`.
    - On all other filesystems: list `<lock>/` once. If `owner-<token>.json` is present,
      return `invalid` with `invalid_reason="legacy_f01_lock"` and `record_token`
      extracted from the filename (when a sole regular `owner-<token>.json` exists). If
      `<lock>/` is empty or contains only valid 0-byte regular non-symlink
      `.init-<TOKEN>` files, return `unlocked`. Otherwise return `invalid` with
      `invalid_reason="not_a_lock"`.
- **Held-directory checks (`<lock>/held/`, once `.xflock-f02` is verified):**
  - **Absent (`ENOENT`) [`XF-INS-01`]:** Unlocked.
  - **Symlink, reparse point, or non-directory [`XF-INS-01`]:** Invalid (`not_a_lock` /
    fail as not a directory).
  - **0 entries [`XF-INS-01`]:** Empty (unlocked or in-transition).
  - **Regular file `owner-<token>.json` that holds a readable `f02+` record
    ([Section 2](#2-owner-record)) with the same `<token>`:**
    - [`XF-INS-01`] If it is the **sole** entry in `<lock>/held/`: valid held lock.
    - [`XF-INS-02`] If **foreign non-owner entries** (such as `.DS_Store`, `._*`,
      `Thumbs.db`, or `.nfs*`) also appear in `<lock>/held/`: contenders MUST fail closed
      (not re-acquire and MUST NOT blindly delete foreign entries); however, a caller
      retiring that exact `<token>` MUST still be permitted to retire
      `owner-<token>.json` ([Section 3.3](#33-release-and-dead-owner-reclaim)). Read-only
      inspection reports the lock as invalid (`foreign_entries`) while surfacing the
      parsed owner record, its liveness, and the foreign entry names; for a sole regular
      unreadable or unsupported-format `owner-<token>.json`, read-only inspection exposes
      the filename token separately (`record_token`) while keeping the parsed owner `null`.
  - **Disappearing entry [`XF-INS-03`]:** If stating or opening `owner-<token>.json`
    inside a live `<lock>/held/` fails with `ENOENT` or `ESTALE`, readers MUST re-list
    `<lock>/held/` rather than classifying it as invalid.
  - **Transient I/O failure [`XF-INS-04`]:** For a contending waiter, an inspection I/O
    error (such as `EMFILE` or `EIO`) MUST NOT be classified as invalid on-disk content;
    it MUST fail closed as `unknown`. A standalone read-only inspection call
    (`inspect_xflock`) propagates operational OS errors directly to its caller.
  - **Linux SMB mounts [`XF-INS-05`]:** On a Linux SMB (`cifs`/`smb3`) mount,
    implementations MUST NOT list `<lock>/` or `<lock>/held/`, and MUST NOT open a record
    inside `<lock>/held/`: while others publish or release, that can hang all of them in
    the Linux `cifs.ko` client kernel until reboot.
    If `statfs` on Linux cannot identify the filesystem of an existing non-symlink
    `<lock>/` (falling back to `statfs(<parent>)` only when `<lock>` is absent,
    `ENOTDIR`, or a symlink—never when `statfs(<lock>)` fails on an existing mount
    point), implementations treat the lock as unknown and MUST NOT list `<lock>/` or
    `<lock>/held/`.
    (macOS SMB `smbfs` mounts are explicitly unsupported—see
    [`xflock-reference.md`](xflock-reference.md#unsupported-filesystems).)
    They use only the names that they know: `<lock>/`, `<lock>/.xflock-f02`,
    `<lock>/held/`, and records whose `<token>` the caller has.
    So a waiter there reports contention without a holder, and never takes over the lock
    of a dead one.
  - **Anything else [`XF-INS-01`]** (non-owner entries with no valid owner file, multiple
    owner files, symlink/FIFO owner file, or an unreadable record): invalid (fail closed;
    never auto-reclaimed).

### 3.3 Release and Dead-Owner Reclaim

One token-named retirement transition serves holder release, operator release by token,
and dead-owner reclaim:

- **Authorization by token only (no `(st_dev, st_ino)` binding) [`XF-RET-03`]:**
  Retirement MUST be authorized solely by exact presence of
  `<lock>/held/owner-<token>.json` matching the target `<token>`. Implementations MUST
  NOT refuse release because `<lock>/`’s or `<lock>/held/`’s `(st_dev, st_ino)` changed
  since acquisition, and MUST NOT require `<lock>/.xflock-f02` to be present in order to
  retire a live lock (so an accidental removal of `.xflock-f02` never traps a holder).
- **Normal retirement via container receipt [`XF-RET-01`]:**
  1. Choose `<attempt_id>` matching the token grammar. A bound lock handle (`XfLock`)
     SHOULD persist a single `<attempt_id>` across retries of `handle.release()` so a
     retry after a lost-reply and unreadable-receipt outage reconciles its own receipt
     and still proves it won. Standalone `release_xflock(path, token=...)` generates a
     fresh `<attempt_id>` per call.
  2. Verify with `lstat` that `<lock>/` and `<lock>/held/` are real non-symlink
     directories and `<lock>/held/owner-<token>.json` is a regular non-symlink file.
     That is enough: release neither lists `<lock>/held/` nor reads the record, so
     foreign siblings and an unreadable record do not block it. Only if this check fails,
     inspect `<lock>/held/` ([Section 3.2](#32-inspection)): if `<lock>/` or
     `<lock>/held/` is absent, empty, or holds a different token, return `false`.
  3. Best-effort refresh `<lock>/held/owner-<token>.json`’s modification timestamp so
     long-held locks produce a fresh receipt timestamp.
  4. Atomically execute
     `rename(<lock>/held/owner-<token>.json, <lock>/retire-<attempt_id>.json)`.
  5. **Reconcile any error from step 4:** An error reply does not prove that the rename
     was not applied (lost NFS `RENAME` reply, soft-mount timeout, interrupted SMB
     request). After **any** error from step 4, before retrying, falling back, or
     reporting the error, refresh any cached view of `<lock>/` and then:
     - If `<lock>/retire-<attempt_id>.json` exists as a regular file with matching
       `token`, this caller won: proceed to step 6 and return `true`.
     - Otherwise, after `ENOENT`, `ESTALE`, or `EINVAL` (which macOS answers when two
       processes rename the same record at once): if `<lock>/held/owner-<token>.json` is
       still present, retry boundedly from step 3; if it is absent, another actor already
       retired `<token>`: return `false`.
     - Otherwise: retry boundedly from step 3 if the platform policy
       ([`conformance/fs-policy-matrix.md`](../conformance/fs-policy-matrix.md)) treats
       the error as transient (including Linux NFSv4 `EREMOTEIO` up to 3 attempts even
       after a slow RPC exceeds the 1-second local cap), unlink in place if the disk is
       full [`XF-RET-02`], or report the error.
     Every retry reuses the same `<attempt_id>` and repeats this check.
  6. Attempt `rmdir(<lock>/held)` (suppressing `ENOENT`, and suppressing
     `ENOTEMPTY`/`EEXIST` when a successor already holds `<lock>/held/`).
  7. Unlink `<lock>/retire-<attempt_id>.json` (suppressing `ENOENT`) and return `true`.
- **Full disk [`XF-RET-02`]:** When step 4 fails with `ENOSPC` or `EDQUOT`, callers
  SHOULD `unlink(<lock>/held/owner-<token>.json)` in place instead and go on with step 6.
  A full XFS or btrfs can refuse the rename, which may need a new block, but not the
  unlink. The unlink names the token too, so it is as safe as the rename, and it works
  with every implementation.
  Callers SHOULD NOT unlink in place after a refused rename (`EIO`) on Linux SMB mounts,
  where the delete can stay pending and block `<lock>/held/`.
- **Foreign siblings left behind [`XF-RET-04`]:** After retiring `owner-<token>.json`,
  if `rmdir(<lock>/held)` fails because foreign non-owner entries remain (and no
  `owner-<token>.json` for a successor is present), implementations MUST NOT blindly
  delete those foreign entries and SHOULD report the leftover entries clearly so an
  operator can inspect and remove them.
  On a Linux SMB mount, where release does not list `<lock>/held/` ([`XF-INS-05`]), it
  returns `true` without such a report.

### 3.4 Bounded Container Pruning

Implementations MAY prune expired protocol-owned entries inside `<lock>/` strictly by
age, never by liveness inference:

- **Holder only [`XF-PRN-05`]:** Only a process that holds the lock prunes entries of
  that lock’s container, and it finishes before returning the lock to its caller.
- **Retention [`XF-PRN-02`]:** An entry MUST be older than **1 hour** before it is
  pruned.
  Waiters SHOULD refresh the `mtime` of `stage-<token>/` every 15 minutes, measured with
  a monotonic clock.
  If a stage is pruned nevertheless, for example after a waiter was suspended, the waiter
  stages again.
- **Age anchor [`XF-PRN-03`]:** Age SHOULD be measured against a current timestamp from
  the same mount (such as the committed `<lock>/held/owner-<token>.json` or `<lock>/`
  `mtime`), using `mtime` for `stage-<token>/`, `clean-<id>/`, and `.init-<token>`, and
  `max(st_mtime, st_ctime)` on POSIX (`st_mtime` on Windows) for
  `retire-<attempt_id>.json`.
- **Detach-first staging cleanup [`XF-PRN-01`]:** Before unlinking any file inside an
  expired `stage-<token>/`, a pruner MUST first atomically
  `rename(<lock>/stage-<token>, <lock>/clean-<id>)` so a paused acquirer can never
  publish an emptied staging directory into `<lock>/held/`. It MAY then unlink
  `owner-<token>.json` inside `clean-<id>/` and remove `clean-<id>/` with `rmdir`.
- **Strict scope [`XF-PRN-04`]:** Pruners MUST only remove entries matching
  `^stage-(<TOKEN>)$`, `^retire-(<TOKEN>)\.json$`, `^clean-(<TOKEN>)$`, or 0-byte
  regular non-symlink `^\.init-(<TOKEN>)$`, MUST NOT follow symlinks or reparse points,
  and MUST ignore all other names (including `.xflock-f02`, `held`, and `.nfs*`). For
  `stage-*`, `clean-*`, and `retire-*`, they MUST keep an entry whose record is
  unreadable, except one whose record file is empty, which is what a crash leaves behind.
  On Linux SMB mounts ([`XF-INS-05`]), pruners MUST skip scanning `<lock>/` rather than
  listing the container directory.

## 4. Conservative Process Liveness Contract

**Fundamental rule [`XF-LIV-05`]: Implementations MUST NEVER judge an owner `dead`
without positive proof.** A reader classifies the owner of a readable record as `alive`,
`dead`, or `unknown`. Any unreadable metadata, ambiguous OS error, clock anomaly, or
out-of-scope host MUST yield `unknown`. Only `dead` permits automatic retirement.

Below, `owner.<member>` is a member of the record, and a local value is the one that the
reader finds for its own process. Evaluate in order:

1. **Same-host scope [`XF-LIV-01`]:**
   - The local node name has the form of `host` and equals `owner.host`.
   - `owner.machine_id` equals local `machine_id` (both MUST be non-null on Windows).
   - On Linux, `owner.pidns` equals local `pidns` (both non-null, with own-PID-namespace
     `/proc`), and `owner.timens` equals local `timens` (distinguishing absent `ENOENT`
     on kernels `< 5.6`, which matches `null`, from unreadable errors such as `EACCES`,
     which MUST fail closed to `unknown`). On non-Linux, `owner.pidns` MUST be `null`.
   - On non-Windows, both `boot_id` values are non-null and equal (on Linux,
     `/proc/sys/kernel/random/boot_id` MUST be rejected as `null` if its `st_dev`
     differs from `/proc` or it appears as a mount point in `/proc/self/mountinfo`
     [`XF-LIV-03`]).
   - If same-host scope fails, classify as `unknown` unless Rule 2 below proves `dead`.
2. **Earlier-boot reclaim (strictly gated) [`XF-LIV-02`]:** A differing `boot_id` on an
   otherwise matching host proves the holder `dead` ONLY when **all** of the following
   hold:
   - `owner.host` equals the local node name and is not a generic name (`localhost`,
     `localhost.localdomain`, `localhost6`, `localhost6.localdomain6`,
     case-insensitive).
   - Both `machine_id` values are non-null and equal.
   - On Linux, `owner.pidns` matches local `pidns` and equals the initial PID namespace
     `pid:[4026531836]` (`PROC_PID_INIT_INO` / `PID_NS_INIT_INO`, `0xEFFFFFFC`).
   - On Linux or macOS, both `boot_id` values are non-null (on Linux, verified not
     bind-mounted [`XF-LIV-03`]) and differ.
   - **Verified local-only filesystem [`XF-LIV-02`, `XF-LIV-03`]:** The lock resides on
     a filesystem verified to be strictly local (non-network, non-shared-VM):
     - **Linux:** Both `statfs` filesystem magic AND the mount’s filesystem type in
       `/proc/self/mountinfo` (matched by the path’s mount ID, not `st_dev`, which btrfs
       subvolumes do not share with mountinfo) MUST belong to a strict local-only
       allow-list (excluding NFS, CIFS/SMB, FUSE, virtiofs, 9p, overlayfs, shared VM
       folders, and unknown types), failing closed if mountinfo cannot be resolved.
       Checking both prevents passthrough filesystems such as `9p` (`v9fs`) from
       spoofing a local host `statfs` magic (such as `EXT4_SUPER_MAGIC`).
     - **macOS:** `statfs` sets `MNT_LOCAL` and the filesystem type excludes virtual,
       network, and shared-VM types.
   - **Boot-time margin [`XF-LIV-02`]:** `token_utc_time` parsed from `<token>` is a
     valid UTC timestamp and strictly precedes the local machine’s current boot time
     minus a 60-second clock-skew margin: `token_utc_time < boot_time - 60s`.
   - Any other boot mismatch MUST classify as `unknown`.
   - *Rationale:* Cloned VMs, container images, and microVM sandboxes frequently share a
     baked `/etc/machine-id` and identical hostname while booting independently with
     distinct kernel `boot_id`s. A verified local-only filesystem cannot be mounted
     read-write by two live kernels simultaneously, whereas shared network, virtiofs, or
     FUSE mounts can; requiring `token_utc_time < boot_time - 60s` adds defense-in-depth
     even if a filesystem is hard to classify, while failing safely to `unknown` on
     backward clock steps.
3. **Process existence and zombie check (same boot) [`XF-LIV-06`]:**
   - Positive proof of `dead`: nonexistent PID (`ESRCH`), Linux state `X`/`x`, Linux
     state `Z` with `num_threads <= 1` (a zombie thread-group leader with
     `num_threads > 1` MUST be classified `alive` [`XF-LIV-04`]), macOS `SZOMB`, or
     Windows signaled process handle
     (`WaitForSingleObject(handle, 0) == WAIT_OBJECT_0` when `SYNCHRONIZE` is granted)
     or exit code `!= STILL_ACTIVE` (implementations MUST NOT use POSIX-emulated
     `kill(pid, 0)` on Windows).
   - Permission denial probing an existing process (`EPERM`, `ERROR_ACCESS_DENIED`)
     proves the PID exists → `alive`.
   - On Linux, `ENOENT` reading `/proc/<pid>/stat` MUST fall through to `kill(pid, 0)`
     so `hidepid=2` `/proc` mounts (which hide other users’ `/proc/<pid>` entries) do
     not falsely treat other users’ live processes as dead.
   - Any other error → `unknown`.
4. **PID reuse check:**
   - **Linux [`XF-LIV-04`]:** Compare `start` exactly when both the recorded and the
     live value are known: recorded `<` live → `dead`; recorded `>` live → `unknown`;
     equal → `alive`. A record with `start: null` MAY confirm a matching running process
     or return `unknown`, and MUST NEVER be judged `dead`. (Clock ticks since boot do
     not move when the wall clock is set; a wall-clock start time on Linux does, because
     it is derived from `btime`.)
   - **macOS and Windows [`XF-LIV-07`]:** Both kernels keep an absolute creation time
     of a process, so `start` is compared with a tolerance of `±1.0` s: recorded start
     earlier by `> 1.0` s → `dead`; later by `> 1.0` s → `unknown`; within `±1.0` s →
     `alive`.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
