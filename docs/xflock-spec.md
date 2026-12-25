# xflock/v1.0 Wire and Interoperability Specification

This document is the language-neutral wire and interoperability specification for
`xflock/v1.0`. Independent implementations in Python, Rust, TypeScript, Go, or other
languages that conform to this specification interoperate safely on shared lock paths.
For design rationale, operational boundaries, and operator recovery, see
[`xflock-reference.md`](xflock-reference.md); for non-normative CPython, Rust, and
TypeScript implementation notes and the verification boundary, see
[`xflock-notes.md`](xflock-notes.md).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and
**MAY** in this document are to be interpreted as described in RFC 2119.
Normative requirements carry stable inline identifiers (`[XF-...]`) traced directly to
the language-neutral conformance suite (`conformance/`).

## 1. On-Disk Layout, Paths, and Naming Grammar

For a lock at `<parent>/<name>`:

- **`<parent>/<name>/` (the lock directory) [`XF-LAY-01`]:** While held, contains one
  regular owner file `<parent>/<name>/owner-<token>.json`. An **empty**
  `<parent>/<name>/` directory is an explicit unlocked or in-transition state.
- **`<parent>/.<name>.locktmp/` (the sidecar directory) [`XF-LAY-02`]:** Administration
  directory on the same filesystem as `<parent>/<name>/`. **Implementations MUST
  tolerate `.<name>.locktmp` vanishing concurrently and MAY remove it when empty.** When
  present, `.<name>.locktmp/` contains only three protocol-owned entry types:
  - **`stage-<token>/owner-<token>.json`:** Pre-populated staging directory published
    into `<parent>/<name>/` by one atomic directory rename.
  - **`retire-<attempt_id>.json`:** Per-attempt retirement receipt moved atomically out
    of `<parent>/<name>/`, then unlinked immediately; crash leftovers age out under
    [Section 3.4](#34-bounded-sidecar-pruning).
  - **`clean-<id>/`:** Used only when pruning an expired `stage-<token>/` directory
    (detach-first rename before unlinking `owner-<token>.json` so a paused acquirer
    cannot publish an emptied staging directory).
- **Recommended permissions [`XF-LAY-04`]:** Writers SHOULD create `owner-<token>.json`
  with mode `0o664` (umask-masked) and directories (`<name>/`, `stage-<token>/`,
  `.<name>.locktmp/`) with mode `0o775` (umask-masked; never world-writable `0o777`).
- **Ignored foreign sidecars [`XF-LAY-03`]:** Any entry inside `.<name>.locktmp/` not
  matching the three protocol patterns above (including NFS `.nfs*` silly-rename files)
  is foreign and MUST NOT be modified or deleted.
- **Recommended `.gitignore` entries:** Name lock paths `*.lock` and ignore both:

```gitignore
# xflock/v1.0 lock directories and sidecar directories
*.lock/
.*.locktmp/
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
  - Inside `<lock>/` and `stage-<token>/`: `^owner-(<TOKEN>)\.json$`
  - Inside `.<name>.locktmp/`: `^stage-(<TOKEN>)$`, `^retire-(<TOKEN>)\.json$`, and
    `^clean-(<TOKEN>)$`
- **UTC timestamp extraction [`XF-TOK-02`]:** To extract `token_utc_time` (required by
  [Section 4](#4-conservative-process-liveness-contract)), readers MUST parse the
  leading `<YYYYMMDD>T<HHMMSS>Z-<ffffff>` prefix as a valid UTC calendar date and time
  in Unix seconds. Impossible calendar values (such as month `13`, day `32`, or second
  `60`) MUST be treated as unparsable and MUST fail closed to `unknown` for time-gated
  checks.

### Bounded Text, Path Anchoring, and Name Validation

A valid **text** string [`XF-NAM-01`] contains at most 255 Unicode code points and none
of: U+0000–U+001F, U+007F–U+009F, U+D800–U+DFFF, U+061C, U+200E, U+200F, U+2028,
U+2029, U+202A–U+202E, or U+2066–U+2069 (controls, surrogates, line/paragraph
separators, and bidirectional controls).

Before performing filesystem mutations, implementations MUST validate the lock path:

1. [`XF-NAM-04`] Reject empty paths and raw trailing `.` or `..` components before
   normalization.
2. [`XF-NAM-04`] Anchor relative paths against the working directory at call time
   without dereferencing a final symlink, so later working-directory changes cannot
   strand release and a symlink at `<lock>` fails as not a directory.
3. Validate `<name>`:
   - [`XF-NAM-01`] Non-empty valid **text** (non-UTF-8 POSIX byte sequences and unpaired
     Windows UTF-16 surrogates MUST be rejected), not `.` or `..`, containing neither
     `/` nor `\`.
   - **No trailing `.` or `' '` (ASCII space) [`XF-NAM-02`]:** Rejected cross-platform
     to avoid POSIX/Win32/SMB alias divergence.
   - **No Windows DOS reserved device names [`XF-NAM-02`]:** Reject `CON`, `PRN`, `AUX`,
     `NUL`, `COM1`–`COM9`, and `LPT1`–`LPT9` (case-insensitive), bare or followed by
     optional ASCII spaces before the first `.` (such as `nul.lock` or `CON .lock`),
     enforced cross-platform.
   - **No characters reserved in Windows file names [`XF-NAM-02`]:** Reject `<name>`
     containing `:`, `<`, `>`, `"`, `|`, `?`, or `*`, enforced cross-platform: NTFS reads
     `name:stream:$type` as a stream of `name` (`x.lock::$INDEX_ALLOCATION` is the
     directory `x.lock`), Win32 reads `NUL:` as a device, and SMB clients store these
     characters under other code points.
     Parent components are not checked.
   - **No reserved sidecar names [`XF-NAM-03`]:** Reject names starting with `.` and
     ending with `.locktmp` under ASCII case folding plus U+212A KELVIN SIGN
     (`\u212a` → `k`).
   - **Filesystem length limit [`XF-NAM-03`]:** Reject `<name>` whose UTF-8 byte length
     exceeds the target filesystem’s `NAME_MAX - 9` (246 bytes on `NAME_MAX = 255`; 134
     bytes on eCryptfs `143`) with a name-too-long error (`ENAMETOOLONG`);
     implementations MAY enforce this either up front (via `pathconf`) or by propagating
     `ENAMETOOLONG` when creating `.<name>.locktmp`.

## 2. Owner Record JSON Schema and Versioning

`owner-<token>.json` is the sole JSON record format in `xflock/v1.0` [`XF-JSN-01`]: a
strict RFC 8259 UTF-8 JSON object (no UTF-8 BOM and no non-standard `NaN`, `Infinity`,
or `-Infinity` tokens anywhere, including unknown keys) whose serialized byte length
MUST NOT exceed **64 KiB** (65,536 bytes), whose JSON container (object/array) nesting
depth MUST NOT exceed **128**, and in which no object at any nesting depth has two
members with the same name.
Depth is the nesting depth in the JSON text: the top-level object is at depth 1, and an
object or array directly inside a container at depth *n* is at depth *n* + 1, whether or
not a reader uses the value.
Braces and brackets inside strings do not count.
Member names are compared after resolving escape sequences, code point by code point,
with no Unicode normalization or case folding; an unpaired surrogate escape compares by
its own value.
Writers MUST NOT emit duplicate member names.
Readers MUST reject records larger than 64 KiB, container nesting depth greater than
128, a duplicate member name in any object (including objects under unknown keys),
invalid UTF-8, malformed or non-standard JSON, or non-object top-level values.
Two readers must never see different values for one field of the same record, so a
duplicate name is rejected and never resolved by position.
Readers MUST validate ignored unknown numeric fields for RFC 8259 syntax without
failing on arbitrary-length digit counts (do not require converting ignored unknown
numbers to host-native or digit-capped integers).

```json
{
  "format": "xflock/v1.0",
  "lock_name": "index.lock",
  "token": "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n",
  "owner": {
    "host": "worker-01.example",
    "pid": 12345,
    "machine_id": "37c7ebc6409b69a8a2a7a1d716905d57",
    "boot_id": "550e8400-e29b-41d4-a716-446655440000",
    "pidns": "pid:[4026531836]",
    "timens": "time:[4026531834]",
    "start_ticks": 987654,
    "create_time": 1766154600.125
  }
}
```

### Top-Level Fields and Versioning

- **`format` (REQUIRED) [`XF-JSN-02`]:** String matching
  `^xflock/v([1-9][0-9]{0,8})\.([0-9]{1,9})$`. Writers conforming to this
  specification emit `"xflock/v1.0"`.
  - **Minor versions (`major == 1`, such as `xflock/v1.1`):** Strictly additive.
    Readers MUST accept any `xflock/v1.<minor>` record and MUST ignore unknown
    top-level and `owner` keys.
  - **Unsupported major versions (`v2.*`) or missing/malformed `format`:** Readers MUST
    fail closed (treat the record as invalid; never reclaim or prune).
- **`token` (REQUIRED) [`XF-JSN-06`]:** String matching the normative token grammar;
  MUST equal `<token>` in the filename `owner-<token>.json`.
- **`owner` (REQUIRED) [`XF-JSN-06`]:** JSON object defined below.
- **`lock_name` (OPTIONAL, informational) [`XF-JSN-06`]:** Writers SHOULD emit
  `lock_name` set to the lock directory’s basename `<name>` for human debugging.
  Readers MUST NOT reject a record for a missing, differently cased, or mismatched
  `lock_name`, and MUST NOT require a same-inode alias check.

### `owner` Object Fields

| Field | Requirement | Type and Normative Semantics |
| --- | --- | --- |
| `host` | REQUIRED [`XF-JSN-03`, `XF-JSN-07`] | Non-empty valid **text**: node name (`uname().nodename` on POSIX; `GetHostNameW` or `GetComputerNameExW(ComputerNamePhysicalDnsHostname)` on Windows—the mixed-case, untruncated DNS host label matching CPython `socket.gethostname()`, not 15-char uppercase NetBIOS `GetComputerNameW` and not an FQDN). Generic names (`localhost`, `localhost.localdomain`, `localhost6`, `localhost6.localdomain6`, `(none)`, case-insensitive) never qualify for earlier-boot reclaim. If the OS returns an empty or text-invalid node name, writers MUST emit `"(none)"` and readers whose own node name is empty or invalid MUST NOT match local scope. |
| `pid` | REQUIRED [`XF-JSN-03`] | Integer in `[1, 2^32 - 1]` (JSON booleans excluded): process identifier. |
| `machine_id` | OPTIONAL nullable [`XF-JSN-03`, `XF-JSN-05`] | Non-empty valid **text** or `null`: keyed HMAC-SHA256 digest of the platform machine identifier (defined below). |
| `boot_id` | OPTIONAL nullable [`XF-JSN-03`, `XF-JSN-08`] | Non-empty valid **text** or `null`: authentic Linux `/proc/sys/kernel/random/boot_id` UUID (rejected if bind-mounted), macOS `sysctl kern.bootsessionuuid` UUID (or `boot:<kern.boottime seconds>`), or Windows diagnostic `boot:<floor(now - GetTickCount64() / 1000)>`. |
| `pidns` | OPTIONAL nullable [`XF-JSN-03`, `XF-JSN-09`] | Non-empty valid **text** or `null`: Linux `readlink("/proc/self/ns/pid")` when `/proc` belongs to the writer’s PID namespace (below); `null` elsewhere. |
| `timens` | OPTIONAL nullable [`XF-JSN-03`, `XF-JSN-09`] | Non-empty valid **text** or `null`: Linux `readlink("/proc/thread-self/ns/time")` (falling back to `/proc/self/ns/time` on `ENOENT`); `null` elsewhere. |
| `start_ticks` | OPTIONAL nullable [`XF-JSN-03`, `XF-JSN-04`] | Integer in `[0, 2^64 - 1]` (JSON booleans excluded) or `null`: Linux field 22 (`starttime`) of `/proc/<pid>/stat` in the writer’s time namespace. |
| `create_time` | OPTIONAL nullable [`XF-JSN-03`, `XF-JSN-04`] | Finite number `> 0` (JSON booleans excluded) or `null`: process start time in Unix seconds (Linux `btime + start_ticks / CLK_TCK`; macOS `proc_pidinfo(PROC_PIDTBSDINFO)`; Windows `GetProcessTimes`). |

Readers MUST treat omitted optional nullable keys identically to `null`, while strictly
validating type and syntax whenever present and non-null [`XF-JSN-03`].
Writers MUST emit `null` for `start_ticks` or `create_time` unless computed accurately
(within 1 s for `create_time`) [`XF-JSN-04`]. **Linux writer rule [`XF-JSN-04`]:** Linux
writers MUST emit `start_ticks` whenever they emit `create_time`; if `start_ticks` is
unavailable, `create_time` MUST be `null`.

- **Exact kernel `boot_id` UUIDs [`XF-JSN-08`]:** An exact kernel `boot_id` matches
  `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
  (case-insensitive). Readers MUST lowercase both sides before comparing.
  `boot:<seconds>` and non-UUID strings are never exact kernel UUIDs.
- **`machine_id` derivation (normative) [`XF-JSN-05`]:** Strip surrounding ASCII
  whitespace from the raw platform identifier bytes and encode the first 32 lowercase
  hex digits of `HMAC-SHA256(key=identifier_bytes, msg=UTF8("xflock/v1.0 machine_id"))`:
  - **Linux:** `/etc/machine-id`, falling through to `/var/lib/dbus/machine-id` if
    `/etc/machine-id` is missing, unreadable, malformed, uninitialized, or all zeros (32
    lowercase hex digits, not all zeros).
  - **macOS:** Hardware UUID (`gethostuuid()`, not all zeros) formatted as an uppercase
    hyphenated UUID (`XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`).
  - **Windows:** `MachineGuid` under `HKLM\SOFTWARE\Microsoft\Cryptography` (64-bit
    registry view, read as `REG_SZ`, stripping any trailing NULs and surrounding ASCII
    whitespace, preserving case verbatim, encoded as UTF-8).
  - **Test vectors:** `0123456789abcdef0123456789abcdef` →
    `37c7ebc6409b69a8a2a7a1d716905d57`; `B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B` →
    `187a414fec730e88463cc477533e4a54`.
- **Linux `/proc` own-PID-namespace rule [`XF-JSN-09`]:** `/proc` matches the caller’s
  PID namespace only when `NStgid:` in `/proc/self/status` (split strictly on LF `\n`,
  never `\r` or Unicode line separators, so embedded line breaks in task names cannot
  forge fields) lists exactly one PID equal to the caller’s PID (falling back to
  `readlink("/proc/self")` matching the decimal PID string).
  Otherwise, writers MUST emit `pidns`, `start_ticks`, and `create_time` as `null` and
  readers MUST classify owners as `unknown`.

## 3. Atomic State Transitions

All transitions MUST refuse symlinks, NTFS junctions, and reparse points at `<lock>/`,
`.<name>.locktmp/`, `stage-<token>/`, `clean-<id>/`, and `owner-<token>.json`, and MUST
verify regular-file type without blocking before reading `owner-<token>.json` or
`retire-<attempt_id>.json` (so planted FIFOs or device nodes never hang callers)
[`XF-PUB-03`].

### 3.1 Publish (Acquire)

1. **Stage [`XF-PUB-01`]:** Create `<parent>/.<name>.locktmp/stage-<token>/` (retrying
   transient errors if `.<name>.locktmp/` vanished concurrently) and write
   `owner-<token>.json` containing the complete JSON record.
   Writers SHOULD flush `owner-<token>.json` (and `stage-<token>/` on POSIX) to durable
   storage before committing whenever post-power-loss reboot recovery is required
   [`XF-PUB-04`].
2. **Commit [`XF-PUB-01`]:** Atomically execute `rename(stage-<token>, <lock>)`.
   - **Success [`XF-PUB-05`]:** The caller holds `<lock>` with `<token>`. If an error or
     interruption occurs after commit before control returns to the caller, the caller
     SHOULD run bounded retirement of its exact `<token>`.
   - **Lost-reply and contention reconciliation [`XF-PUB-02`]:** After `ENOENT`
     (possible lost NFSv3 `RENAME` reply or pruned stage) or after contention errors
     (`EEXIST`, `ENOTEMPTY`, `EACCES`, `EPERM`, `EBUSY`), if inspecting `<lock>/`
     observes a valid `owner-<token>.json` with the acquirer’s own `<token>`, the
     acquirer MUST treat the commit as succeeded and complete handoff cleanly rather
     than stranding its own lock.
     An error from the commit does not prove that the rename was not applied, and that
     inspection can itself fail. An acquirer that gives up (timeout, error, or
     interruption) MUST NOT assume that an attempted commit failed unless
     `stage-<token>` is still present in `.<name>.locktmp/`; otherwise [`XF-PUB-05`]
     applies to `<token>` as if the commit had succeeded.
     To check this, it first refreshes any cached view of `.<name>.locktmp/`, and then
     uses an operation on `stage-<token>` that a client does not answer from cached
     attributes, such as setting its timestamp.
   - **Empty `<lock>/` [`XF-PUB-06`]:** An empty non-symlink `<lock>/` is
     unlocked/in-transition.
     On POSIX, `rename(stage-<token>, <lock>)` atomically replaces it; on filesystems
     where renaming onto an existing empty directory fails (Windows NTFS, SMB), an
     acquirer observing an empty non-symlink `<lock>/` MAY remove it via `rmdir(<lock>)`
     and retry `rename`. Implementations MUST NOT remove non-empty unrelated
     directories.
   - **Dead-owner reclaim [`XF-PUB-07`]:** If automatic reclaim is enabled and
     [Section 4](#4-conservative-process-liveness-contract) proves the observed
     holder `dead`, the contender MAY retire the dead holder’s `<token>` via
     [Section 3.3](#33-release-and-dead-owner-reclaim) and retry `rename`.
   - **Timeout [`XF-PUB-07`]:** On timeout, implementations MUST NOT retire a live or
     unknown holder and MUST NOT write probe files or mutate non-empty lock directories.
     If inspection clears an unlocked empty `<lock>/`, an implementation MAY attempt at
     most one post-deadline `rename` to claim it.

### 3.2 Inspection

Inspection classifies `<lock>/` without changing the contents of any held lock
[`XF-INS-01`].
On a filesystem not verified as local, a waiter may set the timestamps of `<lock>/`,
`.<name>.locktmp/`, and `<parent>/` to refresh a stale client view:

- **Absent (`ENOENT`) [`XF-INS-01`]:** Unlocked.
- **Symlink, reparse point, or non-directory [`XF-INS-01`]:** Fail immediately as not a
  directory.
- **0 entries [`XF-INS-01`]:** Empty (unlocked or in-transition).
- **Regular file `owner-<token>.json` (`<= 64 KiB`, valid `xflock/v1.<minor>` JSON,
  matching `<token>`, valid `owner` schema):**
  - [`XF-INS-01`] If it is the **sole** entry in `<lock>/`: valid held lock.
  - [`XF-INS-02`] If **foreign non-owner entries** (such as `.DS_Store`, `._*`,
    `Thumbs.db`, or `.nfs*`) also appear in `<lock>/`: contenders MUST fail closed (not
    re-acquire and MUST NOT blindly delete foreign entries); however, a caller retiring
    that exact `<token>` MUST still be permitted to retire `owner-<token>.json`
    ([Section 3.3](#33-release-and-dead-owner-reclaim)).
- **Disappearing entry [`XF-INS-03`]:** If stating or opening `owner-<token>.json`
  inside a live `<lock>/` fails with `ENOENT` or `ESTALE`, readers MUST re-list
  `<lock>/` rather than classifying it as invalid.
- **Transient I/O failure [`XF-INS-04`]:** An inspection I/O error (such as `EMFILE` or
  `EIO`) MUST NOT be classified as invalid on-disk content; it MUST fail closed as
  `unknown`.
- **Anything else [`XF-INS-01`]** (non-owner entries with no valid owner file, multiple
  owner files, symlink/FIFO owner file, corrupt or oversized JSON, unsupported major
  format, or token mismatch): invalid (fail closed; never auto-reclaimed).

### 3.3 Release and Dead-Owner Reclaim

One token-named retirement transition serves holder release, operator release by token,
and dead-owner reclaim:

- **Authorization by token only (no `(st_dev, st_ino)` binding) [`XF-RET-03`]:**
  Retirement MUST be authorized solely by exact presence of `<lock>/owner-<token>.json`
  matching the target `<token>`. Implementations MUST NOT refuse release because
  `<lock>/`’s `(st_dev, st_ino)` changed since acquisition (such as after automounter or
  NFS remounts, or FAT/exFAT/SMB `noserverino` inode reloads).
- **Normal retirement via sidecar receipt [`XF-RET-01`]:**
  1. Generate a fresh unique `<attempt_id>` matching the token grammar.
  2. Verify `<lock>/` is a real directory containing a valid `owner-<token>.json` for
     the target `<token>`. If `<lock>/` is absent, empty, or holds a different token,
     return `false`. Foreign non-owner siblings alongside `owner-<token>.json` MUST NOT
     block retiring `owner-<token>.json`.
  3. Ensure `.<name>.locktmp/` exists (tolerating concurrent removal).
  4. Best-effort refresh `owner-<token>.json`’s modification timestamp so long-held
     locks produce a fresh receipt timestamp.
  5. Atomically execute
     `rename(<lock>/owner-<token>.json, .<name>.locktmp/retire-<attempt_id>.json)`.
  6. **Reconcile any error from step 5:** An error reply does not prove that the rename
     was not applied (lost NFS `RENAME` reply, soft-mount timeout, interrupted SMB
     request). After **any** error from step 5, before retrying, falling back, or
     reporting the error, refresh any cached view of `.<name>.locktmp/` and then:
     - If `.<name>.locktmp/retire-<attempt_id>.json` exists as a regular file with
       matching `token`, this caller won: proceed to step 7 and return `true`.
     - Otherwise, after `ENOENT`, `ESTALE`, or macOS `EINVAL`: if
       `<lock>/owner-<token>.json` is still present, `.<name>.locktmp/` vanished
       concurrently: recreate it and retry boundedly from step 3; if it is absent, another
       actor already retired `<token>`: return `false`.
     - Otherwise: retry boundedly from step 3 if the platform policy
       ([`conformance/fs-policy-matrix.md`](../conformance/fs-policy-matrix.md)) treats
       the error as transient, use the [`XF-RET-02`] fallback where that rule allows it,
       or report the error.
     Every retry reuses the same `<attempt_id>` and repeats this check.
  7. Attempt `rmdir(<lock>)` (suppressing `ENOENT`, and suppressing `ENOTEMPTY`/`EEXIST`
     when a successor already holds `<lock>`).
  8. Unlink `.<name>.locktmp/retire-<attempt_id>.json` (suppressing `ENOENT`), MAY
     attempt `rmdir(.<name>.locktmp)` when empty, and return `true`.
- **Degraded direct-`unlink` fallback [`XF-RET-02`]:** When `.<name>.locktmp/` cannot be
  created or entered due to space, quota, or permission errors (`ENOSPC`, `EDQUOT`,
  `EACCES`, `EPERM`), callers MAY fall back to direct token-named
  `unlink(<lock>/owner-<token>.json)` followed by `rmdir(<lock>)`. This fallback is
  equally token-safe and interoperable with all `v1.0` peers.
  Callers SHOULD NOT use it for a refused rename (`EIO`) on Linux SMB mounts, where the
  delete can stay pending and block `<lock>`.
- **Foreign siblings left behind [`XF-RET-04`]:** After retiring `owner-<token>.json`,
  if `rmdir(<lock>)` fails because foreign non-owner entries remain (and no
  `owner-<token>.json` for a successor is present), implementations MUST NOT blindly
  delete those foreign entries and SHOULD report the leftover entries clearly so an
  operator can inspect and remove them.

### 3.4 Bounded Sidecar Pruning

Implementations MAY prune expired protocol-owned entries inside `.<name>.locktmp/`
strictly by age, never by liveness inference:

- **Minimum retention [`XF-PRN-02`]:** Retention MUST be at least **300 seconds**; when
  waiting with a positive timeout, implementations SHOULD use at least
  `max(300s, timeout + 300s)`, and active waiters SHOULD refresh `stage-<token>/`
  `mtime` periodically well inside that window (for example, every 75 s).
- **Age anchor [`XF-PRN-03`]:** Age SHOULD be measured against a current timestamp from
  the same mount (such as the committed `<lock>/` `mtime`), using `mtime` for
  `stage-<token>/` and `clean-<id>/`, and `max(st_mtime, st_ctime)` on POSIX (`st_mtime`
  on Windows) for `retire-<attempt_id>.json`.
- **Detach-first staging cleanup [`XF-PRN-01`]:** Before unlinking any file inside an
  expired `stage-<token>/`, a pruner MUST first atomically
  `rename(stage-<token>, clean-<id>)` so a paused acquirer can never publish an emptied
  staging directory into `<lock>/`. It MAY then unlink `owner-<token>.json` inside
  `clean-<id>/` and remove `clean-<id>/` with `rmdir`.
- **Strict scope [`XF-PRN-04`]:** Pruners MUST only remove entries matching
  `^stage-(<TOKEN>)$`, `^retire-(<TOKEN>)\.json$`, or `^clean-(<TOKEN>)$`, MUST NOT
  follow symlinks or reparse points, and MUST ignore all other names (including
  `.nfs*`).

## 4. Conservative Process Liveness Contract

**Fundamental rule [`XF-LIV-05`]: Implementations MUST NEVER judge an owner `dead`
without positive proof.** A reader classifies a validated `owner` as `alive`, `dead`, or
`unknown`. Any unreadable metadata, ambiguous OS error, clock anomaly, or out-of-scope
host MUST yield `unknown`. Only `dead` permits automatic retirement.

Evaluate in order:

1. **Same-host scope [`XF-LIV-01`]:**
   - Local node name is non-empty valid **text** equal to `owner.host`.
   - `owner.machine_id` equals local `machine_id` (both MUST be non-null on Windows).
   - On Linux, `owner.pidns` equals local `pidns` (both non-null, with own-PID-namespace
     `/proc`), and `owner.timens` equals local `timens` (distinguishing absent `ENOENT`
     on kernels `< 5.6`, which matches `null`, from unreadable errors such as `EACCES`,
     which MUST fail closed to `unknown`). On non-Linux, `owner.pidns` MUST be `null`.
   - On non-Windows, both `boot_id` values are non-null and match (identical strings;
     exact kernel UUIDs compared lowercase; or two `boot:<seconds>` values within `±5` s,
     where each `<seconds>` MUST match `0|[1-9][0-9]{0,14}`: ASCII digits only, with no
     sign, space, underscore, or leading zero; on Linux,
     `/proc/sys/kernel/random/boot_id` MUST be rejected as `null` if its `st_dev`
     differs from `/proc` or it appears as a mount point in `/proc/self/mountinfo`
     [`XF-LIV-03`]).
   - If same-host scope fails, classify as `unknown` unless Rule 2 below proves `dead`.
2. **Earlier-boot reclaim (strictly gated) [`XF-LIV-02`]:** A differing `boot_id` on an
   otherwise matching host proves the holder `dead` ONLY when **all** of the following
   hold:
   - `owner.host` equals the local node name, is non-empty valid **text**, and is not a
     generic name (`localhost`, `localhost.localdomain`, `localhost6`,
     `localhost6.localdomain6`, `(none)`, case-insensitive).
   - Both `machine_id` values are non-null and equal.
   - On Linux, `owner.pidns` matches local `pidns` and equals the initial PID namespace
     `pid:[4026531836]` (`PROC_PID_INIT_INO` / `PID_NS_INIT_INO`, `0xEFFFFFFC`).
   - On Linux or macOS, both `boot_id` values are authentic exact kernel UUIDs (on
     Linux, verified not bind-mounted [`XF-LIV-03`]) whose lowercase forms differ.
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
   - **Linux [`XF-LIV-04`]:** Compare `start_ticks` exactly when both recorded and live
     values are known: recorded `<` live → `dead`; recorded `>` live → `unknown`; equal
     → `alive`. **A Linux record with `create_time` and `start_ticks: null` MAY confirm
     a matching running process or return `unknown`, and MUST NEVER be judged `dead`.**
     (Linux derives process wall-clock start time from `/proc/stat` `btime + start_ticks
     / CLK_TCK`, and `btime` shifts whenever the wall clock steps forward under NTP or
     VM resume, making a live process appear newer than its recorded `create_time`.)
   - **macOS and Windows [`XF-LIV-07`]:** Both kernels retain an absolute process
     creation timestamp (`proc_pidinfo(PROC_PIDTBSDINFO)` on macOS; `GetProcessTimes` on
     Windows), so comparing `create_time` with a `±1.0` s tolerance is sound: recorded
     start earlier by `> 1.0` s → `dead`; later by `> 1.0` s → `unknown`; within `±1.0`
     s → `alive`.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
