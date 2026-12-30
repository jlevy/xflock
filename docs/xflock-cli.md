# `xflock` CLI Reference

`xflock` provides a standalone command-line interface for running shell commands under an
exclusive `xflock` directory lock, inspecting locks without mutating disk, releasing stuck
locks safely by exact token, and removing idle `f02` lock containers offline.

The CLI ships in the Python package (`xflock`, `uvx xflock`, or `python -P -m xflock`).

## Installation and Invocation

```shell
# Run without installing globally (with uv):
uvx xflock --version

# Install as a standalone CLI tool:
uv tool install xflock
# or:
pip install xflock
```

Prefer invoking `xflock` (or `uvx xflock`). When invoking as a Python module, pass `-P`
(`python -P -m xflock`) so files in the current working directory (such as a local
`json.py`) cannot shadow Python’s standard library.

## Subcommands and Grammar

```text
xflock [--version | -V] [--help | -h] <command> ...

xflock run [OPTIONS] <LOCK_PATH> -- <COMMAND> [ARGS...]
  -w, --timeout <SECONDS>         Max contention wait (default: 30; finite)
  -n, --nonblock                  Try once (--timeout 0); mutually exclusive with --timeout
      --poll-interval <SECONDS>   Mean poll sleep in seconds (default: 0.05)
      --no-reclaim-dead           Disable automatic dead-owner reclaim
  -p, --make-parents              Create missing parent directories before staging
      --no-fsync                  Skip pre-commit fsync
      --private                   Create new lock dirs/files with owner-only POSIX modes (0700/0600)
  -E, --conflict-exit-code <N>    Exit code on LockTimeoutError (0..255; default: 75)
  -q, --quiet                     Suppress xflock diagnostics on stderr (child unaffected)

xflock inspect [--json] [--] <LOCK_PATH>
  Read-only inspection of <LOCK_PATH> via inspect_xflock().

xflock release [--json] --token <TOKEN> [--] <LOCK_PATH>
  ABA-safe operator retirement via release_xflock(lock_path, token=token).
  --token is mandatory and validated against XF-TOK-01.

xflock clean [--json] [--] <LOCK_PATH>
  Offline cleanup of an idle f02 container via clean_xflock(lock_path).
  Run only when no process is using <LOCK_PATH>; refuses active, non-empty, unmarked,
  or legacy f01 directories (and restores .xflock-f02 best-effort if rmdir races).
```

### Parsing Rules

- **Version output:** `--version` / `-V` writes `xflock <VERSION> (<impl>)` (for example
  `xflock 0.2.0 (python)`) to `stdout` and exits `0`.
- **No option abbreviation:** Long options must be spelled in full (`--time` is rejected
  with exit `64`).
- **Strict decimal numbers:** `--timeout` and `--poll-interval` must match
  `^[0-9]+(\.[0-9]+)?$` (rejecting empty strings, surrounding whitespace, signs, hex
  literals, underscores, scientific notation, `NaN`, and `inf`). `--conflict-exit-code`
  must match `^[0-9]+$` and lie in `0..255` (including `0`, useful for cron skip-if-busy).
- **Option ordering and `--`:** On `inspect`, `release`, and `clean`, options may appear
  before or after `<LOCK_PATH>`, and `--` ends option parsing so parent directories
  starting with `-` work (for example `xflock inspect -- -dir/app.lock`). On `run`, the
  first `--` is mandatory before `<COMMAND>`; options before `--` may appear before or
  after `<LOCK_PATH>`, and a lock path whose parent starts with `-` should be written
  `./-dir/app.lock`.
- **Direct execution (`shell=False`, `close_fds=False`):** `xflock run` executes
  `<COMMAND>` directly without a shell and preserves inherited file descriptors (such as
  Bash `<(...)` process substitutions and `make -j` jobserver pipes). On Windows, invoke
  `.cmd` and `.bat` scripts through `cmd /c` (for example
  `xflock run state/app.lock -- cmd /c script.cmd`).
- **Quiet mode (`-q` / `--quiet`):** Suppresses `xflock:` messages on `stderr` without
  affecting `<COMMAND>`’s `stdout` or `stderr`.

### Locking a Whole Bash Script (Self-Re-Exec Pattern)

To protect a multi-step Bash script that shares local variables and shell functions under
one lock—without an unsafe acquire-and-exit subcommand—put one line at the top of the
script:

```bash
#!/usr/bin/env bash
set -euo pipefail
[ -n "${APP_LOCKED:-}" ] || exec env APP_LOCKED=1 xflock run /path/to/app.lock -- bash "$0" "$@"

# Critical section runs here with normal shell functions and local variables.
```

## Exit-Code Contract

Wrapper errors use `sysexits.h`-aligned codes (`64`, `73`–`76`) so they stay distinct from
ordinary command exit codes (`0`, `1`, `2`):

| Code | Meaning | Subcommands |
| --- | --- | --- |
| `0` | Success: child exited `0` and released cleanly (`run`); inspection succeeded (`inspect`); token retired (`release`); idle container removed (`clean`). | all |
| `1` | Token was not held (`released: false` on `release`) or container was already absent (`cleaned: false` on `clean`); in `run`, `1` comes exclusively from `<COMMAND>`. | `release`, `clean` |
| `64` | CLI usage error, invalid option syntax or number, invalid lock path or name (`XF-NAM-02`/`04`), or invalid `--token` (`XF-TOK-01`). | all |
| `73` | `ForeignEntriesLeftoverError`: owner record was retired (lock released), but foreign entries remain in `<lock>/held/`. | `run` (when child exited `0`), `release` |
| `74` | `InvalidLockContainerError` (`legacy_f01_lock`, `not_a_lock`, or `not_empty`) or operational OS/filesystem error (`ParentNotFound`, `NotADirectory`, Linux FUSE `ENOTSUP`, `EACCES`, `ENOSPC`, `EIO`, or release `OSError` when child exited `0`). | all |
| `75` | `LockTimeoutError` (contention, `-n`, or timeout; overridable with `-E`). | `run` |
| `76` | `LockLostError`: the lock was no longer held at release time (exclusivity may have been compromised). | `run` (when child exited `0`) |
| `126` | `<COMMAND>` found but not executable (`EACCES`, `EISDIR`, `ENOEXEC`, or Windows `ERROR_BAD_EXE_FORMAT` / `ERROR_ACCESS_DENIED`). | `run` |
| `127` | `<COMMAND>` not found (`ENOENT`, or Windows `ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND`). | `run` |
| `128 + sig` | POSIX signal termination (Wait and Cooperative Exit: after release, `xflock` restores `SIG_DFL` and self-signals `sig`). | `run` |
| `<C>` | Exact exit code of `<COMMAND>` on clean release, or when `C != 0` and release also fails (release diagnostic still goes to `stderr`). On Windows, unsigned crash codes `>= 2^31` (such as `0xC0000005`) are converted to signed 32-bit values before exiting. | `run` |

Note that if `<COMMAND>` itself exits with `73`–`76`, `xflock run` forwards that code
verbatim; inspect `stderr` (which prefixes wrapper errors with `xflock:`) to distinguish
wrapper failures from child exit codes.

`xflock inspect` exits `0` for every structural lock state (`unlocked`, `empty`, `locked`,
`unlisted`, `contended`, and `invalid`). It exits non-zero only on usage/path errors
(`64`) or operational/non-directory errors (`74`).

## Structured JSON Output (`xflock-cli/v1`)

Pass `--json` to `xflock inspect`, `xflock release`, or `xflock clean` for
machine-readable output on `stdout`. Usage and validation errors (exit `64`) write
diagnostics to `stderr` without emitting partial JSON. Non-UTF-8 bytes in paths or foreign
filenames are replaced with `U+FFFD` so JSON output never contains lone surrogates.

### `xflock inspect --json <LOCK_PATH>`

Exit `0`:

```json
{
  "schema": "xflock-cli/v1",
  "command": "inspect",
  "lock_path": "/abs/path/state/example.lock",
  "status": "locked",
  "holder_state": "running",
  "invalid_reason": null,
  "token": "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n",
  "record_token": "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n",
  "owner": {
    "xflock": "f02",
    "token": "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n",
    "host": "worker-01.example",
    "pid": 12345,
    "machine_id": "d37febb2c74b26b885fd490fa98c892c",
    "boot_id": "550e8400-e29b-41d4-a716-446655440000",
    "pidns": "pid:[4026531836]",
    "timens": "time:[4026531834]",
    "start": 987654
  },
  "foreign_entries": [],
  "detail": null,
  "error": null
}
```

Exit `74` (non-directory/symlink or operational OS error): `"status"` is `null` (never
`"error"`), and `"error"` carries `{ "kind": "not_a_directory" | "io_error", "message": "..." }`.

### `xflock release --json --token <TOKEN> <LOCK_PATH>`

```json
{
  "schema": "xflock-cli/v1",
  "command": "release",
  "lock_path": "/abs/path/state/example.lock",
  "token": "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n",
  "released": true,
  "foreign_entries": [],
  "error": null
}
```

- Exit `0`: `"released": true`, `"error": null`.
- Exit `1`: `"released": false`, `"error": null`.
- Exit `73`: `"released": true`, `"foreign_entries": [...]`, `"error": { "kind": "foreign_entries_leftover", "message": "..." }`.
- Exit `74`: `"released": null` (indeterminate per `XF-RET-01`; retry only with the same
  original token), `"error": { "kind": "invalid_container" | "not_a_directory" | "io_error", "message": "..." }`.

### `xflock clean --json <LOCK_PATH>`

```json
{
  "schema": "xflock-cli/v1",
  "command": "clean",
  "lock_path": "/abs/path/state/example.lock",
  "cleaned": true,
  "invalid_reason": null,
  "entries": [],
  "error": null
}
```

- Exit `0`: `"cleaned": true`, `"invalid_reason": null`, `"entries": []`, `"error": null`.
- Exit `1`: `"cleaned": false`, `"invalid_reason": null`, `"entries": []`, `"error": null` (lock path already absent).
- Exit `74`: `"cleaned": null`, top-level `"invalid_reason": "legacy_f01_lock" | "not_a_lock" | "not_empty" | null` and `"entries": [...]`, and `"error": { "kind": "invalid_container" | "not_a_directory" | "io_error", "message": "..." }`.

In text mode, all disk-read paths, hostnames, foreign filenames, and detail strings have
control characters escaped so untrusted filenames cannot inject terminal escape sequences.

## Signal Handling and Process Lifetime (`xflock run`)

### Four-Phase Signal Table

Before acquiring the lock, `xflock run` installs handlers for `SIGTERM`, `SIGHUP`,
`SIGINT`, `SIGQUIT`, `SIGUSR1`, and `SIGUSR2` on POSIX—leaving any signal that was
already `SIG_IGN` at startup ignored (so `nohup xflock run ...` stays immune to
`SIGHUP`). `SIGCHLD` is reset to `SIG_DFL` before spawning `<COMMAND>`.

| Phase | First signal | Later signals |
| --- | --- | --- |
| **Waiting for lock** | Interrupt acquisition via a one-shot handler, run full bounded rollback (covering active and unsettled tokens), then exit by that signal (WCE). | Ignored until rollback finishes. |
| **Acquired, before spawn** | Release the lock cleanly without spawning `<COMMAND>`, then exit by that signal. | Ignored until release finishes. |
| **Command running** | Forward to `<COMMAND>` (see TTY rule below) and continue waiting for `<COMMAND>` to exit; never forward after the child is reaped. | Same. |
| **Command ended, releasing** | Finish `lock.release()`, then report `<COMMAND>`’s exit status (or WCE if `<COMMAND>` died by signal). | Ignored until release finishes. |

### Interactive TTY, Group Signals, and Windows

- **TTY `SIGINT` / `SIGQUIT`:** `<COMMAND>` stays in the same process group so
  interactive TTY reads and `Ctrl-Z` work. If any of `stdin`, `stdout`, or `stderr` is a
  TTY, `xflock run` catches `SIGINT` and `SIGQUIT` without re-sending them because the
  terminal driver already signaled the foreground group (allowing `Ctrl-\` thread dumps
  when `<COMMAND>` catches `SIGQUIT`). When none is a TTY, both are forwarded directly.
- **Group-wide `SIGTERM` / `SIGHUP`:** `SIGTERM`, `SIGHUP`, `SIGUSR1`, and `SIGUSR2` are
  always forwarded to `<COMMAND>` (unless inherited as `SIG_IGN`). When an external
  supervisor such as `timeout(1)` or `systemd` signals the whole process group, `<COMMAND>`
  can therefore receive `SIGTERM` or `SIGHUP` twice.
- **Wait and Cooperative Exit (WCE):** If `<COMMAND>` terminates by a POSIX signal `sig`
  (or acquisition is interrupted by `sig`), `xflock run` releases the lock, restores
  `SIG_DFL` for `sig`, and self-signals `sig` so enclosing Bash loops stop cleanly on
  `Ctrl-C`. If `<COMMAND>` handles a signal and exits `0`, `xflock run` exits `0`.
- **Windows:** `xflock run` installs a custom Python `SIGINT` handler (never `SIG_IGN`,
  which Windows inherits into child processes) so `<COMMAND>` receives `CTRL_C_EVENT`
  while `xflock` stays alive to release the lock. Windows has no graceful `SIGTERM`, and
  `xflock run` does not attach Win32 Job Objects.

### Workload Lifetime and `SIGKILL` Boundaries

- **Direct child lifetime (unlike `flock(1)`):** Because `xflock` is a directory lock
  rather than an inherited file-descriptor lock, `xflock run` releases the lock as soon as
  `<COMMAND>` exits. `<COMMAND>` must stay alive until every protected writer finishes;
  detached background writers spawned by `<COMMAND>` are not protected once `<COMMAND>`
  exits.
- **Never `SIGKILL` only the wrapper:** `SIGKILL`ing *only* `xflock run` (for example via
  `subprocess.run(["xflock", "run", ...], timeout=...)`) kills the PID recorded in
  `owner-<token>.json` while `<COMMAND>` keeps running, allowing a local contender to
  reclaim the lock. Terminate via `SIGTERM`/`SIGINT` or signal the process group instead.

## Platform Caveats

- **Linux SMB mounts (`XF-INS-05`):** `xflock inspect` returns `status: unlisted` without
  listing `<lock>/` or `<lock>/held/` (exit `0`; an idle initialized container without
  `held/` returns `status: unlocked`). Inspect held locks on the server or after stopping
  waiters, then release with `xflock release --token <TOKEN> <LOCK_PATH>`. Because
  `xflock clean` intentionally lists `<lock>/` to verify it is empty, run `xflock clean` on
  Linux SMB **strictly offline** after every contender has stopped.
- **Expired crash leftovers blocking `xflock clean`:** If a crashed process left an old
  `stage-*`, `retire-*`, `clean-*`, or `.init-*` entry inside `<lock>/`, `xflock clean`
  exits `74` (`invalid_reason: "not_empty"`). Once the 1-hour retention window has elapsed
  (off Linux SMB), one normal acquire-and-release cycle (for example
  `xflock run <LOCK_PATH> -- true`) prunes expired protocol entries automatically so
  `xflock clean` succeeds afterward.
- **Linux FUSE mounts (`XF-NAM-05`):** `xflock run` fails with exit `74` (`ENOTSUP`).
  `xflock inspect` and `xflock release` skip the FUSE check so operators can still inspect
  and recover locks.
- **Remote NFS caches:** Because `xflock inspect` is strictly read-only and never writes
  timestamps, it can observe a stale client directory cache on remote NFS mounts.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
