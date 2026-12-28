# xflock Wire and Interoperability Specification

This document is the language-neutral wire and interoperability specification for
`xflock`. Independent implementations in Python, Rust, TypeScript, Go, or other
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

A lock at `<parent>/<name>`, called `<lock>` below, is one directory:

```text
<lock>/                                  made by the first acquire, never removed
<lock>/held/owner-<token>.json           present exactly while the lock is held
<lock>/stage-<token>/owner-<token>.json  record of an acquirer, before it is published
<lock>/retire-<attempt_id>.json          receipt of a release in progress
<lock>/clean-<id>/                       expired stage that a pruner detached
<lock>/.xflock                           marker, only on Linux SMB mounts (XF-LAY-07)
```

- **`<lock>/` (the lock directory) [`XF-LAY-02`]:** An acquirer creates it with one
  `mkdir` when it is missing. **Implementations MUST NOT remove it**: not on release,
  rollback, timeout, or pruning. When no process uses the lock, it is normally empty,
  and it MAY then be removed by hand with `rmdir`, which a file system refuses while the
  directory holds anything (on a Linux SMB mount, after `<lock>/.xflock` is deleted,
  [`XF-LAY-07`]). If it disappears while a process acquires, that process creates it
  again and stages again, until its deadline. If `<parent>` is missing, the acquire fails
  at once. The lock directory contains `held/` and three protocol-owned entry types:
  - **`stage-<token>/owner-<token>.json`:** Pre-populated staging directory published
    as `<lock>/held/` by one atomic directory rename.
  - **`retire-<attempt_id>.json`:** Per-attempt retirement receipt moved atomically out
    of `<lock>/held/`, then unlinked immediately; crash leftovers age out under
    [Section 3.4](#34-bounded-pruning).
  - **`clean-<id>/`:** Used only when pruning an expired `stage-<token>/` directory
    (detach-first rename before unlinking `owner-<token>.json` so a paused acquirer
    cannot publish an emptied staging directory).
- **`<lock>/held/` (the held directory) [`XF-LAY-01`]:** While the lock is held, contains
  one regular owner file `owner-<token>.json`. An absent `held/` is unlocked. An
  **empty** `held/` is an explicit unlocked or in-transition state.
- **Recommended permissions [`XF-LAY-04`]:** Writers SHOULD create `owner-<token>.json`
  with mode `0o664` (umask-masked) and directories (`<lock>/`, `stage-<token>/`, and so
  `held/`) with mode `0o775` (umask-masked; never world-writable `0o777`).
- **Ignored foreign entries [`XF-LAY-03`]:** Any entry inside `<lock>/` other than `held`
  and the three protocol patterns above (including NFS `.nfs*` silly-rename files,
  `.DS_Store`, and `Thumbs.db`) is foreign and MUST NOT be modified or deleted.
- **Foreign entries do not block [`XF-LAY-05`]:** A foreign entry in `<lock>/` MUST NOT
  change what any operation does: an acquirer does not wait or fail because of it, a
  release does not report it, and inspection does not report it.
  Foreign entries in `<lock>/held/` do block the lock ([Section 3.2](#32-inspection)).
- **Locks of xflock 0.2 and earlier [`XF-LAY-06`]:** xflock 0.1.x and 0.2.x published
  the record directly in `<lock>/`, which existed only while the lock was held, and staged
  in a sibling directory `<parent>/.<name>.locktmp/` (named `<parent>/<name>.locktmp/` by
  0.2.x when `<name>` starts with `.`). They cannot share a lock with this layout, so a
  name in `<lock>/` that matches `^owner-(<TOKEN>)\.json$` makes an acquire fail at once
  ([Section 3.1](#31-publish-acquire)), and inspection reports it as invalid
  ([Section 3.2](#32-inspection)). Nothing in this specification reads or removes such a
  record, or a sibling directory, and no message names the sibling directory.
- **Marker on Linux SMB mounts [`XF-LAY-07`]:** `<lock>/.xflock` is an empty regular
  file. It says that `<lock>/` has not been empty since a listing found no record of
  xflock 0.2 or earlier in it, so no program of those versions can publish there any
  more, and an acquirer need not list `<lock>/` again for [`XF-LAY-06`]. Listing
  `<lock>/` while others publish or release in it can stall them on a Linux SMB mount
  ([`XF-INS-05`]).
  - Only where [`XF-INS-05`] applies, which is on a mount not known to be another file
    system than Linux SMB (also when `statfs` fails on Linux), do implementations create
    the marker or look for it. The test asks about the file system of `<lock>/` itself,
    which can be a mount point. Elsewhere they MUST NOT create it, look for it, or remove
    it. The marker is sound on every file system, so a wrong guess costs one small file:
    an implementation that cannot name the file system on Linux makes it on a local disk
    too.
  - An acquirer creates it only after a listing of `<lock>/` that found no such record,
    made while its own `stage-<token>/` was in `<lock>/`
    ([Section 3.1](#31-publish-acquire), step 1.4): the stage keeps `<lock>/` non-empty
    from before the listing, and the marker from then on. Implementations MUST NOT
    create it before such a listing, or without one.
  - It is created with `O_CREAT | O_EXCL` and the mode of `owner-<token>.json`
    ([`XF-LAY-04`]; umask-masked). Every error of that call is ignored: the next stage
    lists `<lock>/` again.
  - **Implementations MUST NOT remove it**: not on release, rollback, timeout, or
    pruning. Pruning and inspection ignore it as a foreign entry ([`XF-LAY-03`],
    [`XF-LAY-05`]). If it is deleted by hand, the next stage lists `<lock>/` and creates
    it again.
- **Recommended `.gitignore` entry:** Name lock paths `*.lock` and ignore them:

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
  - Inside `<lock>/`: `^held$`, `^stage-(<TOKEN>)$`, `^retire-(<TOKEN>)\.json$`, and
    `^clean-(<TOKEN>)$`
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
   `^[A-Za-z0-9._][A-Za-z0-9._-]{0,127}$`, that ends with `.`, that ends with `.locktmp`
   in any ASCII letter case, or whose part before the first `.` is, in any ASCII letter
   case, a Windows device name: `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, or `LPT1`–`LPT9`.
   This small alphabet means the same thing on every system and file server, and no lock
   directory has the name of a sibling directory of xflock 0.2 and earlier
   ([`XF-LAY-06`]).
   A dotfile lock such as `.app.lock` (or `..job.lock`) is valid. Callers **SHOULD NOT**
   place lock names that differ only in ASCII case in the same directory: they name one
   lock on a case-insensitive file system and two on another.
   No other rule applies to parent components.
4. [`XF-NAM-05`] On Linux, refuse to acquire a lock whose parent directory is on a FUSE
   mount (`statfs` type `FUSE_SUPER_MAGIC`, `0x65735546`) with `ENOTSUP` (`Unsupported` in
   Rust). That magic covers userspace FUSE mounts (`gcsfuse`, `s3fs`, `rclone mount`,
   `sshfs`), `virtiofs` host-folder shares, and rootless container `fuse-overlayfs`.
   If the caller asks for missing parent directories, check the deepest directory that
   exists before making any, and the parent again after.
   A release does not check this.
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
{"xflock":"f01","token":"20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n","host":"worker-01.example","pid":12345,"machine_id":"d37febb2c74b26b885fd490fa98c892c","boot_id":"550e8400-e29b-41d4-a716-446655440000","pidns":"pid:[4026531836]","timens":"time:[4026531834]","start":987654}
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
| `xflock` | canonical format tag `^f(?:0[1-9]\|[1-9][0-9]{1,3})$` (`"f01"`–`"f09"`, `"f10"`–`"f9999"`) | Self-descriptive format tag of the record. This specification defines `"f01"`. |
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

Every format of xflock reads the records of every earlier format. No format needs to
read the record of a later one [`XF-JSN-01`]:

- Format tags are self-descriptive strings matching `^f(?:0[1-9]|[1-9][0-9]{1,3})$`
  (`f01`–`f09`, `f10`–`f9999`) and increase monotonically (`f01`, `f02`, …, `f99`,
  `f100`, …, `f9999`). Any change to the members of the record or to their meaning
  advances to the next format tag.
- A reader looks at `xflock` before any other member. If it matches the canonical format
  grammar and its number is greater than the newest format the reader knows (for example,
  `f02` read by an `f01` reader), the record is unreadable whatever its other members
  are, and the timeout message says `"unsupported lock format: f02"`—a newer version of
  xflock holds the lock and this program needs an upgrade.
- A reader of format `f(n)` reads every record from `f01` through `f(n)`. The conformance
  vectors hold one example record of each format, and an example is never changed or
  removed.

From xflock 0.3 on, the following is the same in every format, so two programs using
different formats never hold one lock at the same time; only cleanup after a crash needs
a reader that knows the record:

- the lock directory `<parent>/<name>/`, which stays, and the publication of
  `<parent>/<name>/held/` in it by one atomic rename (Section 3.1);
- the names `held/`, `owner-<token>.json`, `stage-<token>/`, `retire-<id>.json`, and
  `clean-<id>/`, and the token grammar;
- the record has the grammar above and at most 4096 bytes, and its `xflock` member is
  its canonical format tag, so every reader finds the format of a record of any later
  format.

The layout is not part of the format, so a change of the layout does not change the
format tag. xflock 0.2 and earlier write format `f01` as well, in the layout of
[`XF-LAY-06`]. A program of that layout and one of this layout do not share a lock, and
never hold one at the same time either: a program of this layout fails at once when it
finds a record of the earlier layout (Section 3.1), and a program of the earlier layout
publishes only onto an absent or empty `<lock>/`, and otherwise takes `held/` or a stage
for a foreign entry and waits until its timeout.

### Derived Values

- **`machine_id` derivation (normative) [`XF-JSN-05`]:** Strip surrounding ASCII
  whitespace from the raw platform identifier bytes and encode the first 32 lowercase
  hex digits of `HMAC-SHA256(key=identifier_bytes, msg=UTF8("xflock machine_id"))`.
  The domain string `"xflock machine_id"` is deliberately versionless so future format
  readers (`f02`, `f03`, …) compute the same `machine_id` digest when comparing against
  `f01` locks on the same host.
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
`<lock>/held/`, `stage-<token>/`, `clean-<id>/`, and `owner-<token>.json`, and MUST
verify regular-file type without blocking before reading `owner-<token>.json` or
`retire-<attempt_id>.json` (so planted FIFOs or device nodes never hang callers)
[`XF-PUB-03`]. An existing `<lock>/` or `<lock>/held/` that is a symlink, a reparse
point, or not a directory fails as not a directory.
A transition checks each path once, with `lstat`, before it uses it.
It does not check again for a path that is replaced in the meantime: whoever can write
`<lock>/`, or `<parent>` when it is not sticky, can also remove the lock, so such a check
would protect nothing.

No rule of this specification compares inode numbers.
Two locks are told apart by the token in the name of the record, and an SMB client can
make up a new inode number for each answer.

### 3.1 Publish (Acquire)

1. **Stage [`XF-PUB-01`]:**
   1. Create `<lock>/` with one `mkdir` if it is missing ([`XF-LAY-02`]). An existing
      `<lock>/` must be a real directory ([`XF-PUB-03`]).
      If the `mkdir` fails with a permission error, which a file system can answer for
      an existing name in a directory that this user may not write, the caller looks at
      `<lock>` with `lstat`: it uses a real directory, refuses a symlink, reparse point,
      or other file as after `EEXIST`, and fails with the permission error if `<lock>` is
      missing.
   2. Create `<lock>/stage-<token>/` and write `owner-<token>.json` containing the
      complete JSON record.
      Writers SHOULD flush `owner-<token>.json` (and `stage-<token>/` on POSIX) to durable
      storage before committing whenever post-power-loss reboot recovery is required
      [`XF-PUB-04`].
   3. **Lock directory of another user in a sticky directory [`XF-PUB-08`]:** On POSIX,
      if `<parent>` has the sticky bit (`S_ISVTX`) and all users may write it
      (`S_IWOTH`), and the owner of `<lock>/` is neither the owner of `<parent>` nor the
      caller, the caller MUST remove its stage and fail at once with `EPERM`. The message
      of the error is this one line:

      > refusing to use lock directory `<lock>`: it belongs to another user, and
      > `<parent>` has the sticky bit: use a directory that only the programs that share
      > this lock can write, or let the owner of `<parent>` create `<lock>`

      The caller here is the owner that `fstat` reports on the still open descriptor of
      the record that the caller has just written, not its effective user ID: an NFS
      server that maps users would otherwise make a client refuse its own lock
      directory. It is not taken from an `lstat` of the stage either, because the owner
      of `<lock>/` can replace the stage.
      The caller looks at `<parent>` with `stat`, which follows a symlink (`/tmp` is one
      on macOS), and at `<lock>/` with `lstat`, only when `<parent>` is sticky and
      writable by all users.
      If one of these lookups fails, the caller treats the error as a failed listing in
      step 4: it stages again until its deadline if the path is missing or stale
      (`ENOENT`, `ESTALE`) or the error is transient on a Linux SMB mount, and fails with
      any other error. It never continues to the commit without an answer.
      This check comes before step 4. Release and inspection do not apply it.
      The owner of `<lock>/` can rename or remove `held/` and every stage in it, and in a
      sticky directory such as `/tmp` any user can create `<lock>/` first. Linux applies
      the same rule to files in sticky directories that all users may write
      ([`fs.protected_regular`](https://docs.kernel.org/admin-guide/sysctl/fs.html#protected-regular)
      `= 1`). A sticky directory that only a group may write, such as a team directory
      with mode `1770`, is used as any other directory: its users trust each other.
      This check cannot tell apart owners that the system does not map: in a user
      namespace, the files of every user outside it show the same overflow ID (`65534`),
      and an NFS server that squashes all users (`all_squash`) gives every file one
      owner. There, a `<lock>/` of another user can look like one of the caller's own,
      and the check accepts it.
   4. **Lock of xflock 0.2 or earlier [`XF-LAY-06`]:** Before the first commit of this
      stage, list `<lock>/` once. If a name in it matches `^owner-(<TOKEN>)\.json$`, the
      caller MUST remove its stage and fail at once, whatever its timeout: it does not
      wait, retry, or take the lock over.
      If `<lock>/` is missing or stale (`ENOENT`, `ESTALE`), or the listing fails with an
      error that the implementation treats as transient on a Linux SMB mount, the caller
      stages again until its deadline, as for a vanished stage. It fails with any other
      error of the listing.
      This check is made once for each new stage, not on each retry of the commit.
      It is sound because xflock 0.2 and earlier publish only onto an absent or empty
      `<lock>/`, and the stage keeps `<lock>/` non-empty from before the listing until
      `held/` exists.
      Where [`XF-INS-05`] applies, the marker of [`XF-LAY-07`] replaces the listing once
      it exists:
      1. Before the listing, the caller looks at `<lock>/.xflock` with `lstat`, without
         following a link. If an entry of that name exists, whatever its type, the caller
         does not list `<lock>/` and goes on to the commit. Only `ENOENT` leads to the
         listing. Any other error, `ESTALE` included, counts as a failed listing, as
         above.
      2. After a listing that found no record of xflock 0.2 or earlier, the caller
         creates `<lock>/.xflock` with `O_CREAT | O_EXCL`, ignores every error of that
         call, and goes on to the commit. After a listing that found one, it creates no
         marker.
      The error is the general error of the implementation, and its message is this one
      line, where `owner-<token>.json` is the first such name in sorted order:

      > lock `<lock>` is held by xflock 0.2 or earlier (`<lock>/owner-<token>.json` names
      > its process), and this version cannot share a lock with it: stop every program
      > that uses xflock 0.2 or earlier on this lock, delete `<lock>/owner-<token>.json` if
      > it is still there, upgrade those programs to xflock 0.3 or later, and run this
      > again

      The message names only that file: a program of this version may hold `<lock>` by
      the time someone reads it, and deleting `<lock>` would then give the lock a second
      holder.

2. **Commit [`XF-PUB-01`]:** Atomically execute `rename(<lock>/stage-<token>, <lock>/held)`.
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
     Samba then moves the emptied directory to `<lock>/held` and reports success.
     If an error or interruption occurs after commit before control returns to the caller,
     the caller SHOULD run bounded retirement of its exact `<token>`.
   - **Refused commit [`XF-PUB-02`]:** An error from the commit does not tell whether the
     rename was applied, because an NFS or SMB client can lose the reply.
     `stage-<token>` tells it: while it is still present in `<lock>/`, the caller has not
     acquired `<lock>`. So, whatever the error is:
     - If `stage-<token>` is present, the caller waits and repeats the `rename` until its
       deadline. It reports the error at once only if waiting cannot help: `<parent>` does
       not exist, this user may not write `<lock>/` (on POSIX, according to `access`), or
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
   - **Empty `<lock>/held/` [`XF-PUB-06`]:** An empty non-symlink `held/` is
     unlocked/in-transition.
     On POSIX, `rename(stage-<token>, held)` atomically replaces it; on filesystems
     where renaming onto an existing empty directory fails (Windows NTFS, SMB on macOS), an
     acquirer observing an empty non-symlink `held/` MAY remove it via
     `rmdir(<lock>/held)` and retry `rename`. Implementations MUST NOT remove non-empty
     unrelated directories.
   - **Dead-owner reclaim [`XF-PUB-07`]:** If automatic reclaim is enabled and
     [Section 4](#4-conservative-process-liveness-contract) proves the observed
     holder `dead`, the contender MAY retire the dead holder’s `<token>` via
     [Section 3.3](#33-release-and-dead-owner-reclaim) and retry `rename`.
   - **Timeout [`XF-PUB-07`]:** On timeout, implementations MUST NOT retire a live or
     unknown holder and MUST NOT write probe files or mutate a non-empty `held/`.
     The error names the last refusal of the commit, except `ENOTEMPTY` and `EEXIST`,
     which are the usual answers while somebody holds the lock.
     If inspection clears an unlocked empty `held/`, an implementation MAY attempt at
     most one post-deadline `rename` to claim it.

### 3.2 Inspection

Inspection classifies `<lock>/held/` without changing the contents of any held lock
[`XF-INS-01`].
On a filesystem not verified as local, a contending waiter may set the timestamps of
`<lock>/held/` and `<lock>/` to refresh a stale client view; a standalone read-only
inspection API (`inspect_xflock`) MUST NOT mutate the filesystem at all (no `mkdir`,
`rmdir`, `unlink`, `rename`, or `utime`, including parent revalidation on Linux SMB), so
it does not create `<lock>/` either, and after a `dead` liveness verdict SHOULD re-`lstat`
`<lock>/held/owner-<token>.json` once (retrying within the bounded transition retries if
gone) so a normal concurrent release is not misreported as `dead`:

- **`<lock>/` absent (`ENOENT`) [`XF-INS-01`]:** Unlocked.
- **`<lock>/` without `held/` [`XF-INS-01`]:** Unlocked, whatever else `<lock>/` holds
  ([`XF-LAY-05`]), with one exception: inspection lists `<lock>/`, and a name in it that
  matches `^owner-(<TOKEN>)\.json$` makes the lock invalid (`unsupported_format`), with
  the message of [`XF-LAY-06`] as its detail. Such a lock is never reported as unlocked.
  Where [`XF-INS-05`] applies, inspection first looks at the marker of [`XF-LAY-07`] with
  `lstat`: if an entry of that name exists, it reports the lock as unlocked without a
  listing, and after any error it lists `<lock>/`. Inspection never creates the marker.
- **`<lock>/` or `<lock>/held/` a symlink, reparse point, or non-directory
  [`XF-INS-01`]:** Fail immediately as not a directory.
- **`held/` with 0 entries [`XF-INS-01`]:** Empty (unlocked or in-transition).
- **Regular file `owner-<token>.json` in `held/` that holds a readable record
  ([Section 2](#2-owner-record)) with the same `<token>`:**
  - [`XF-INS-01`] If it is the **sole** entry in `held/`: valid held lock.
  - [`XF-INS-02`] If **foreign non-owner entries** (such as `.DS_Store`, `._*`,
    `Thumbs.db`, or `.nfs*`) also appear in `held/`: contenders MUST fail closed (not
    re-acquire and MUST NOT blindly delete foreign entries); however, a caller retiring
    that exact `<token>` MUST still be permitted to retire `owner-<token>.json`
    ([Section 3.3](#33-release-and-dead-owner-reclaim)). Read-only inspection still reports
    the directory as invalid (`foreign_entries`) while surfacing the parsed owner record,
    its liveness, and the foreign entry names; for a sole regular unreadable or newer-format
    `owner-<token>.json`, read-only inspection may expose the filename token separately
    (`record_token`) while keeping the parsed owner `null`.
- **Disappearing entry [`XF-INS-03`]:** If stating or opening `owner-<token>.json`
  inside a live `<lock>/held/` fails with `ENOENT` or `ESTALE`, readers MUST re-list
  `held/` rather than classifying it as invalid.
- **Transient I/O failure [`XF-INS-04`]:** For a contending waiter, an inspection I/O
  error (such as `EMFILE` or `EIO`) MUST NOT be classified as invalid on-disk content; it
  MUST fail closed as `unknown`. A standalone read-only inspection call (`inspect_xflock`)
  propagates operational OS errors directly to its caller.
- **Linux SMB mounts [`XF-INS-05`]:** On such a mount, implementations MUST NOT list
  `<lock>/held/` or open a record in it: while others publish or release, that can stall
  every process of the client that publishes or releases there (a listing for 5 to 9 s each time on Linux 7.0 with Samba 4.23.6; see
  [`xflock-notes.md`](xflock-notes.md#runtime-behavior-performance-and-ownership)).
  If `statfs` on Linux names the file system of neither `<parent>` nor `<lock>/`, as on a
  soft SMB mount while the client reconnects, they treat the lock in the same way.
  They use only the names that they know, which are `<lock>/held/` itself and records
  whose `<token>` the caller has.
  So a waiter there reports contention without a holder, and never takes over the lock of a
  dead one.
  Listing `<lock>/` itself, which stays while `held/` comes and goes in it, is allowed
  there for pruning ([Section 3.4](#34-bounded-pruning)) and, until the marker of
  [`XF-LAY-07`] exists, for [`XF-LAY-06`] and for inspection when `held/` is absent.
  Such a listing can stall publishes too, which is why the marker replaces it.
- **Anything else in `held/` [`XF-INS-01`]** (non-owner entries with no valid owner
  file, multiple owner files, symlink/FIFO owner file, or an unreadable record): invalid
  (fail closed; never auto-reclaimed).

### 3.3 Release and Dead-Owner Reclaim

One token-named retirement transition serves holder release, operator release by token,
and dead-owner reclaim:

- **Authorization by token only (no `(st_dev, st_ino)` binding) [`XF-RET-03`]:**
  Retirement MUST be authorized solely by exact presence of
  `<lock>/held/owner-<token>.json` matching the target `<token>`. Implementations MUST
  NOT refuse release because the `(st_dev, st_ino)` of `<lock>/` or `held/` changed since
  acquisition (such as after automounter or NFS remounts, or FAT/exFAT/SMB `noserverino`
  inode reloads).
- **Normal retirement via receipt [`XF-RET-01`]:**
  1. Generate a fresh unique `<attempt_id>` matching the token grammar.
  2. Look at `<lock>` once with `lstat`, before anything changes: a symlink, reparse
     point, or other file that is not a directory fails as not a directory
     ([`XF-PUB-03`]). Every other answer, an error included, is left to the checks that
     follow. Release never creates `<lock>/`. Then verify with `lstat` that
     `<lock>/held/` is a real directory and `owner-<token>.json` for the target `<token>`
     is a regular file in `held/`. That is enough: release neither lists `held/` nor
     reads the record, so foreign siblings and an unreadable record do not block it.
     Only if this check fails, inspect `held/` ([Section 3.2](#32-inspection)): if it is
     absent, empty, or holds a different token, return `false`.
  3. Best-effort refresh `owner-<token>.json`’s modification timestamp so long-held
     locks produce a fresh receipt timestamp.
  4. Atomically execute
     `rename(<lock>/held/owner-<token>.json, <lock>/retire-<attempt_id>.json)`.
  5. **Reconcile any error from step 4:** An error reply does not prove that the rename
     was not applied (lost NFS `RENAME` reply, soft-mount timeout, interrupted SMB
     request). After **any** error from step 4, before retrying, falling back, or
     reporting the error, refresh any cached view of `<lock>/` and `held/`, and then:
     - If `<lock>/retire-<attempt_id>.json` exists as a regular file with matching
       `token`, this caller won: proceed to step 6 and return `true`.
     - Otherwise, after `ENOENT`, `ESTALE`, or `EINVAL` (which macOS answers when two
       processes rename the same record at once): if `<lock>/held/owner-<token>.json` is
       still present, retry boundedly from step 3; if it is absent, another actor already
       retired `<token>`: return `false`.
     - Otherwise: retry boundedly from step 3 if the platform policy
       ([`conformance/fs-policy-matrix.md`](../conformance/fs-policy-matrix.md)) treats
       the error as transient, unlink in place if the disk is full [`XF-RET-02`], or
       report the error.
     Every retry reuses the same `<attempt_id>` and repeats this check.
  6. Attempt `rmdir(<lock>/held)` (suppressing `ENOENT`, and suppressing
     `ENOTEMPTY`/`EEXIST` when a successor already holds the lock).
  7. Unlink `<lock>/retire-<attempt_id>.json` (suppressing `ENOENT`) and return `true`.
     `<lock>/` stays ([`XF-LAY-02`]).
- **Full disk [`XF-RET-02`]:** When step 4 fails with `ENOSPC` or `EDQUOT`, callers
  SHOULD `unlink(<lock>/held/owner-<token>.json)` in place instead and go on with step 6.
  A full XFS or btrfs can refuse the rename, which may need a new block, but not the
  unlink. The unlink names the token too, so it is as safe as the rename, and it works
  with every implementation.
  Callers SHOULD NOT unlink in place after a refused rename (`EIO`) on Linux SMB mounts,
  where the delete can stay pending and block `held/`.
- **Foreign siblings left behind [`XF-RET-04`]:** After retiring `owner-<token>.json`,
  if `rmdir(<lock>/held)` fails because foreign non-owner entries remain (and no
  `owner-<token>.json` for a successor is present), implementations MUST NOT blindly
  delete those foreign entries and SHOULD report the leftover entries clearly so an
  operator can inspect and remove them.
  On a Linux SMB mount, where release does not list `held/` ([`XF-INS-05`]), it returns
  `true` without such a report.

### 3.4 Bounded Pruning

Implementations MAY prune expired protocol-owned entries inside `<lock>/` strictly by
age, never by liveness inference:

- **Holder only [`XF-PRN-05`]:** Only a process that holds the lock prunes entries of that
  lock's directory, and it finishes before it returns the lock to its caller.
- **Retention [`XF-PRN-02`]:** An entry MUST be older than **1 hour** before it is pruned.
  Waiters SHOULD refresh the `mtime` of `stage-<token>/` every 15 minutes, measured with a
  monotonic clock.
  If a stage is pruned nevertheless, for example after a waiter was suspended, the waiter
  stages again.
- **Age anchor [`XF-PRN-03`]:** Age SHOULD be measured against a current timestamp from
  the same mount (such as the `mtime` of the committed `<lock>/held/`), using `mtime` for
  `stage-<token>/` and `clean-<id>/`, and `max(st_mtime, st_ctime)` on POSIX (`st_mtime`
  on Windows) for `retire-<attempt_id>.json`.
- **Detach-first staging cleanup [`XF-PRN-01`]:** Before unlinking any file inside an
  expired `stage-<token>/`, a pruner MUST first atomically
  `rename(stage-<token>, clean-<id>)` so a paused acquirer can never publish an emptied
  staging directory as `<lock>/held/`. It MAY then unlink `owner-<token>.json` inside
  `clean-<id>/` and remove `clean-<id>/` with `rmdir`.
- **Strict scope [`XF-PRN-04`]:** Pruners MUST only remove entries matching
  `^stage-(<TOKEN>)$`, `^retire-(<TOKEN>)\.json$`, or `^clean-(<TOKEN>)$`, MUST NOT
  follow symlinks or reparse points, and MUST ignore all other names (including `held`,
  a record of [`XF-LAY-06`], the marker `.xflock` of [`XF-LAY-07`], and `.nfs*`). They
  MUST keep an entry whose record is unreadable, except one whose record file is empty,
  which is what a crash leaves behind.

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
