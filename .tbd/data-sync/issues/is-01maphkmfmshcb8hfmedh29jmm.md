---
type: is
id: is-01maphkmfmshcb8hfmedh29jmm
title: "Design: TypeScript lock paths"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:00.243Z
updated_at: 2026-12-27T16:39:28.927Z
closed_at: 2026-12-27T16:39:28.927Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 5. TypeScript paths

Findings: #11 B1, B3, B5; #12 B11.

### Rules

1. **Path syntax belongs to the real host.** One module constant, `HOST_WIN = process.platform === "win32"`, selects separators and drive handling. Nothing reads the path text to choose a style, and `ops.fs.platform` (which the fault harness sets to simulate another OS) selects OS policy only, never path syntax. The harness simulates win32 over real POSIX paths; real paths are parsed by the host's rules, so it keeps working.
2. **Windows anchoring equals Python's** (`ntpath.splitroot` plus the `pathlib` join), except that TypeScript refuses a drive-relative path on another drive (unchanged, loud).
3. **A relative path is anchored only to a working directory that the text really names.** Otherwise TypeScript refuses and asks for an absolute path.
4. **Non-UTF-8 bytes:** only the final name must be valid text (`XF-NAM-01`). Rust supports such parents on Unix. TypeScript cannot name them and fails loudly.

### 5.1 Path style (#11 B1). Owner #11

- `typescript/src/protocol.ts:265`: delete `isWindowsStylePath`.
- `splitParentAndBase`, `joinChildPath`, `parentDirPath`, `baseNamePath`, `locktmpDir` (`:273-335`) take an optional last parameter `win: boolean = HOST_WIN` and pass it down. No production call site passes it (about 70 call sites in `locking.ts`, `fs.ts` and `protocol.ts` stay as they are). In Windows mode `joinChildPath` always joins with `\`; the "which separator does the parent use" guess goes away, because 5.2 normalizes `/` to `\`.
- `validateLockPath(lockPath, cwd, platform = process.platform)`: the three production call sites (`locking.ts:3018`, `:3376`, `:3395`) stop passing `ops.fs.platform === "win32" ? ...`; they pass only the lazy working directory of 5.3. The `platform` parameter stays for vector tests.
- Tests (unit, every host, with `win = false` passed explicitly): `parentDirPath("/tmp/a\\b/app.lock") === "/tmp/a\\b"`; `joinChildPath("/tmp/a\\b", "x") === "/tmp/a\\b/x"`; `locktmpDir("/tmp/C:dir/app.lock") === "/tmp/C:dir/.app.lock.locktmp"`.
- Test (end to end, POSIX hosts): for a parent named `we\ird` and one named `C:dir`: the first `acquireXflock` succeeds and its owner file is inside `<lock>/`; a second with `timeoutMs: 0` rejects with `LockTimeoutError`, `holderState === "running"`; after release the parent directory is empty.
- Tier 2 scenario for every port (owner #9), because this was a two-holder regression that only one port's unit tests could see:

```json
{"id": "parent-directory-name-with-backslash",
 "description": "A backslash in a parent directory name is an ordinary character on POSIX: the owner record lives inside <lock>/ and a second acquirer waits.",
 "spec_ids": ["XF-LAY-01", "XF-LAY-02"], "requires_capabilities": ["backslash_in_names"], "setup": [],
 "steps": [
  {"op": "mkdir", "path": "we\\ird"},
  {"op": "hold_start", "handle": "h", "lock": "we\\ird/app.lock", "timeout": 0.5, "save_token_as": "TOK"},
  {"op": "assert_exists", "present": ["we\\ird/app.lock/owner-{{TOK}}.json"]},
  {"op": "acquire", "lock": "we\\ird/app.lock", "timeout": 0.0,
   "expect": {"ok": false, "error_kind": "timeout", "holder_state": "running", "holder_token_var": "TOK"}},
  {"op": "hold_cmd", "handle": "h", "cmd": "release", "expect": {"released": true}},
  {"op": "assert_exists", "empty_dir": "we\\ird"}]}
```

  New host capability `backslash_in_names` in `_probe_host_capabilities`: in the probe directory, `mkdir` a directory named `back\slash` and require `os.listdir` to return exactly that name (false on Windows, where the name means two levels and `mkdir` fails). Add it to the `capabilities` list of the Linux and macOS conformance legs.
- Risk: a harness test may rely on Windows path rules being applied to a POSIX path when the platform is simulated. I found none (no test passes a Windows-style string to these helpers or through `acquireXflockWithOps`; the Windows strings go to `validateLockPath(..., "win32")` directly). The suite run in #11 settles it.

### 5.2 Windows anchoring (#11 B5). Owner #11 for the code, #9 for the vectors, #8 for the Python refactor

Windows-mode `validateLockPath` becomes (prototype checked against Python on 49 inputs: `design/probe/winpath/proto.mjs`, same result as `PureWindowsPath` on Python 3.12 and 3.13 for all but the two documented cases below):

1. `norm` = the input with every `/` replaced by `\`. `trimmed` = `norm` without trailing `\`. Empty: reject.
2. `[drive, root, rest] = winSplitRoot(trimmed)`, a direct port of CPython 3.12 `ntpath.splitroot`:
   - starts with `\\`: `start` = 8 if the first 8 characters, upper-cased, are `\\?\UNC\`, else 2; `i` = index of `\` from `start`; `j` = index of `\` from `i + 1`; if either is missing the whole string is the drive (no root, no rest); else drive = up to `j`, root = `\`, rest = after `j`.
   - starts with one `\`: no drive, root `\`, rest = the remainder.
   - ASCII letter then `:`: drive = two characters; root = `\` if the third character is `\`, else none.
   - otherwise: all three empty except rest = the string.
3. `tail` = the part of `rest` after its last `\`. Reject when `tail` is empty, `.` or `..`, or not a valid lock name. This is what rejects a share root (`\\server\share`), `\\server`, `\\?\C:`, `\\?\UNC\server\share`, `C:` and `C:\`: their `rest` is empty.
4. Drive and root both present: absolute; return `trimmed`.
5. Otherwise read the working directory (5.3), replace `/` by `\`, and split it the same way into `[cdrive, croot, crest]`. Require a drive, and a root unless the drive starts with `\\` (a bare share). `cbase` = `cdrive + "\"` + `crest` without trailing `\`.
   - rooted (no drive, root present): return `cdrive + "\" + rest`. This anchors `\app.lock` to `\\server\share\app.lock` under a UNC working directory.
   - drive-relative (drive, no root): if the drive equals `cdrive` ignoring ASCII case, return `cbase` joined with `rest`; else `RangeError` "unsupported cross-drive relative lock path" as today.
   - relative: return `cbase` joined with `rest`. Leading `.\` segments of `rest` are dropped, as today. `..` is never collapsed.

`winDriveRoot` (`protocol.ts:1389`) is no longer used by `validateLockPath`.

Two documented differences, neither can give two holders:

- `C:app.lock` with the working directory on `D:`: Python and Rust use the per-drive working directory (`GetFullPathNameW`); TypeScript refuses. Stays refused in 0.1.0.
- A bare `\\server`: Python 3.11 reads it as the rooted name `server` and anchors it to the current drive; Python 3.12+, Rust and TypeScript reject it. Not in the vectors. Deferred to a bead.

**Python (#8), so that one function is evaluated by the vectors on every host.** `_protocol._validate_lock_path` keeps its behaviour and is split:

```python
def _anchor_lock_path(raw: str, *, cwd: Callable[[], str], win: bool) -> PurePath:
    # today's checks, with seps = "\\/" if win else "/", flavour = PureWindowsPath if win else PurePosixPath,
    # path = flavour(raw); name check; if not path.is_absolute(): path = flavour(cwd()) / path
def _validate_lock_path(lock_path):
    raw = os.fspath(lock_path)
    pure = _anchor_lock_path(raw, cwd=os.getcwd, win=os.name == "nt")
    path = Path(pure)
    return path if path.is_absolute() else Path(os.path.abspath(raw))   # cross-drive drive-relative only
```

`cwd` is a callable so that an absolute path never calls `os.getcwd()` (as today).

**Vectors (#9).** New family `win_lock_path_cases` in `conformance/vectors/names_and_paths.json`. In `devtools/generate_vectors.py` each case is a literal `(id, spec_ids, input, cwd, expected)`; the generator computes `_anchor_lock_path(input, cwd=..., win=True)` and fails if the result differs from the literal. The expected values are therefore hand-written (the family is its own golden for `XF-NAM-04`, section 11.2 #9 B3), and a Python version that parses a path differently stops the generator instead of rewriting the reference. Checked here on Python 3.11.18, 3.12.3 and 3.13.18, which agree on every case below; not on 3.14, which CI uses. Case shape: `{"id", "spec_ids", "input", "cwd", "cwd_independent": bool, "expected": {"valid": bool, "anchored": str}}`; `anchored` only when valid. `spec_ids`: `XF-NAM-04`, plus `XF-NAM-02` for the two name cases. Cases (input, working directory, expected):

| Input | Working directory | Expected |
| --- | --- | --- |
| `\app.lock` | `\\server\share\dir` | `\\server\share\app.lock` |
| `\sub\app.lock` | `\\server\share` | `\\server\share\sub\app.lock` |
| `\app.lock`, `/app.lock` | `C:\work` | `C:\app.lock` |
| `\app.lock` | `\\?\C:\work` | `\\?\C:\app.lock` |
| `\app.lock` | `\\?\UNC\server\share\dir` | `\\?\UNC\server\share\app.lock` |
| `app.lock` | `C:\work`; `C:\`; `\\server\share`; `\\server\share\`; `\\server\share\dir`; `\\?\C:\work` | `C:\work\app.lock`; `C:\app.lock`; `\\server\share\app.lock` (twice); `\\server\share\dir\app.lock`; `\\?\C:\work\app.lock` |
| `sub\app.lock`, `sub/app.lock` | `C:\work` | `C:\work\sub\app.lock` |
| `.\app.lock` | `C:\work` | `C:\work\app.lock` |
| `..\app.lock` | `C:\work\x` | `C:\work\x\..\app.lock` |
| `C:app.lock`, `C:sub\app.lock` | `C:\work` | `C:\work\app.lock`, `C:\work\sub\app.lock` |
| `c:app.lock` | `C:\work` | valid (no `anchored`: Python versions spell the drive letter differently) |
| `C:\app.lock`, `C:/app.lock`, `C:\dir\app.lock\`, `C:\dir\app.lock\\` | `D:\work` | `C:\app.lock` (twice), `C:\dir\app.lock` (twice) |
| `\\server\share\app.lock`, `//server/share/app.lock`, `\\?\C:\app.lock`, `\\?\UNC\server\share\app.lock`, `\\.\C:\app.lock` | `C:\work` | the same path, with `\` |
| `\\server\share`, `\\server\share\`, `\\?\C:`, `\\?\C:\`, `\\?\UNC\server\share`, `C:`, `C:\`, `\`, `\\` | `C:\work` | invalid |
| `C:\dir\.`, `C:\dir\..`, `C:.`, `C:..` | `C:\work` | invalid |
| `C:\dir\CON.lock`, `C:nul.lock` | `C:\work` | invalid (`XF-NAM-02`) |

Who evaluates the family: Python on every host through `_anchor_lock_path(win=True)`; TypeScript on every host through `validateLockPath(input, cwd, "win32")`; Rust on Windows hosts only, for the cases the generator marks `"cwd_independent": true` (the input has a drive and a root, or the case is invalid): compare `valid`, and `anchored` with the returned path. Rust's relative, rooted and drive-relative forms are anchored by `GetFullPathNameW` itself; add one `#[cfg(windows)]` test that checks `\x.lock`, `x.lock` and `<drive>:x.lock` against the real `current_dir()`.

Guard against a family that a port silently does not read: each port's vector test asserts that the set of case-list keys in `names_and_paths.json` is exactly the set it handles (Rust lists `win_lock_path_cases` as handled on Windows and declared elsewhere). A new family then fails each port's test until it is wired.

TypeScript unit tests (owner #11): the refusal of `C:app.lock` under `D:\work`; the existing cases at `tests/xflock.test.ts:2799-2805` and `tests/async_and_properties.test.ts:819` keep passing.

### 5.3 Working directory that is not valid UTF-8 (#11 B3). Owner #11

Decision: refuse. Node has no byte-exact working directory (`process.cwd()` replaces invalid bytes with U+FFFD), and supporting it would need byte paths through every call.

- `validateLockPath` takes `cwd: string | (() => string)` and evaluates it only for a path that is not absolute. Today the call sites call `ops.fs.getCwd()` eagerly, so an absolute lock path fails when the working directory was deleted; Python does not. That difference goes away.
- New raw op `FsOps.statIdentity(path): string`, `"<dev>:<ino>"` from `fs.statSync(path, { bigint: true })`.
- Production passes `() => anchoringCwd(ops)`: `cwd = ops.fs.getCwd()`; if `ops.fs.statIdentity(cwd) !== ops.fs.statIdentity(".")`, or either call fails, throw `RangeError`: "cannot anchor a relative lock path: the working directory cannot be named as text (its path is not valid UTF-8, or it was moved or removed); pass an absolute lock path". Applied on every platform. Cost: two `stat` calls per call with a relative path.
- Fault harness (`tests/fault_helpers.ts`, `createFaultRuntime`): next to `getCwd: () => rootDir` add `statIdentity: (p) => baseFs.statIdentity(p === "." ? rootDir : p)`.
- Test (Linux only; macOS file systems reject such names): create `caf\xe9` with a `Buffer` path; run a child through `sh -c 'cd "$1"/caf$(printf "\351") && exec "$2" "$3"'` that calls `acquireXflockSync("app.lock", { timeoutMs: 0, makeParents: true })`; expect the `RangeError`, and (reading the parent with `{ encoding: "buffer" }`) no sibling directory was created. Control in the same child: an absolute lock path elsewhere is acquired and released.
- Documented limit (README and matrix, #13): TypeScript cannot address a lock whose path contains bytes that are not UTF-8. It reports "parent directory does not exist"; it never locks a different directory silently.

### 5.4 Rust: parent directory that is not valid UTF-8 (#12 B11). Owner #12

Decision: support it on Unix. `XF-NAM-01` constrains the final name only, Python supports it, and Rust already anchors the same lock when the path is relative.

- `protocol::validate_lock_path` (`protocol.rs:917-984`), `#[cfg(unix)]` branch on `as_os_str().as_bytes()`: reject empty and NUL; trim trailing `/`; the tail after the last `/` must be valid UTF-8, not `.` or `..`, and a valid lock name; build the `PathBuf` from the trimmed bytes; anchor with `current_dir()` when relative. Messages print the path with `to_string_lossy()` through `escape_diagnostic_str`.
- Windows keeps `to_str()`: a path with an unpaired surrogate anywhere is refused (loud). Documented with the TypeScript limit.
- `locking.rs:82` (`normcase_key`), `:1149`, `:1174`, `:1184`: key the three tables by `OsString` instead of a lossy string, so two byte-different paths never share an entry. (Today a collision would only share a release mutex or a prune throttle; the SMB record key also contains the token.)
- Tests: `validate_lock_path` accepts `/srv/parent_\xff_dir/valid.lock` and keeps the bytes; rejects `/srv/ok/bad_\xff.lock`; on Linux, acquire and release under a real `parent_\xff_dir`.

### Order

#8: `_anchor_lock_path`. #9: the vector family, its goldens, the backslash scenario and capability. #11: 5.1 to 5.3 and the TypeScript evaluation of the family. #12: 5.4 and the Windows test. #13: the two documented limits in the matrix and the READMEs.
