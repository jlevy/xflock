---
type: is
id: is-01maphkn1z47g5b67pc1hjdeza
title: "Design: test gaps and the hidepid scenario"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:00.831Z
updated_at: 2026-12-27T16:39:28.943Z
closed_at: 2026-12-27T16:39:28.943Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 7. High test gaps and the hidepid scenario

Findings: #12 B1, #11 B2, #12 B4, #11 B9, #9 B7.

### What keeps the gaps closed

The mutations in the findings survive because a fake replaces a whole decision, so the real decision is never run. Three things close this, and each one fails loudly if someone reopens it:

1. **Structure.** The code that decides sits above the seam and is tested with raw facts. TypeScript: section 6.1 removes every member that returns a conclusion, and a guard test pins the member list. Rust: the small functions below take paths or closures, and `RealLiveness` and `RealFs` only pass real inputs to them.
2. **The ledger** (section 8): rule 4 (a Python test above Layer 0 cannot be mapped to vectors alone), rule 6 (a named native test must exist) and rule 10 (no ignored or skipped tests).
3. **One real scenario in the shared suite**, run through every driver, that a "live holder judged dead" regression fails: the hidepid scenario below, with its capability listed in `--require-capabilities` on the Linux CI leg, so it cannot be skipped silently.

### 7.1 The hidepid two-uid scenario. Owner #9; each port's driver joins in its own PR

Design: the lock is **planted**, not held by a driver under another uid. The runner starts a `sleep` as a second uid, writes an owner record that names that process with the local host identity, and then runs the driver's `acquire` as the invoking user behind a procfs mounted with `hidepid=2` in a private mount namespace. No driver runs as another user, so there is nothing to set up for paths, groups, umask or foreign-owned lock files.

Checked here (kernel 6.18.44, sudo 1.9.15 with `env_reset`, `secure_path` and `use_pty`), as a non-root user with passwordless sudo and with the exact commands below: Python and TypeScript give `running` in the control step, `unknown` behind hidepid (with `/proc/<pid>` invisible and `kill` returning `EPERM`), and acquire after the kill. A TypeScript build with `EPERM` mapped to "dead" acquires behind hidepid while the process is alive, so the scenario fails that mutant. The host's `/proc` mount was unchanged afterwards and no process was left. Rust was not run; it joins in #12. Probe script: `design/probe/ci_like/ci_like2.py`.

Scenario, in `conformance/scenarios/core_scenarios.json`:

```json
{"id": "hidden-procfs-live-foreign-uid-never-dead",
 "description": "Linux, two uids, procfs mounted with hidepid=2: a live holder that this user cannot see in /proc and cannot signal (EPERM) is never judged dead. The waiter times out with holder_state unknown and leaves the record; once the process is gone, the same waiter reclaims.",
 "spec_ids": ["XF-LIV-05", "XF-LIV-06"], "requires_capabilities": ["linux_hidepid_two_uid"], "setup": [],
 "steps": [
  {"op": "foreign_process_start", "handle": "other"},
  {"op": "write_owner", "dir": "hidden.lock", "owner_preset": "foreign_live", "foreign_handle": "other", "save_token_as": "HID_TOK"},
  {"op": "acquire", "lock": "hidden.lock", "timeout": 0.0, "reclaim_dead": true,
   "expect": {"ok": false, "error_kind": "timeout", "holder_state": "running", "holder_token_var": "HID_TOK"}},
  {"op": "acquire", "lock": "hidden.lock", "timeout": 0.0, "reclaim_dead": true, "procfs": "hidepid",
   "expect": {"ok": false, "error_kind": "timeout", "holder_state": "unknown", "holder_token_var": "HID_TOK"}},
  {"op": "assert_exists", "present": ["hidden.lock/owner-{{HID_TOK}}.json"]},
  {"op": "foreign_process_kill", "handle": "other"},
  {"op": "acquire", "lock": "hidden.lock", "timeout": 0.5, "reclaim_dead": true, "release_after": true, "procfs": "hidepid",
   "expect": {"ok": true, "released": true}},
  {"op": "assert_exists", "empty_dir": "."}]}
```

Why each step: the control acquire proves that the planted identity is right (a wrong start time would read as a recycled pid and be reclaimed, and a wrong host identity would read `unknown` without hidepid). The last acquire proves that `unknown` came from the hidden live process and not from a scope mismatch: the same waiter, behind the same procfs, reclaims once the process is gone.

Runner changes in `conformance/run_conformance.py` (function names as at L2):

- `_ScenarioContext`: a table of foreign processes (`Popen` of the `sudo` child, pid, `start_ticks`, `create_time`). `cleanup()` kills any that are left.
- Step `foreign_process_start`: pick the first uid from 61000 that `pwd.getpwuid` does not know; `Popen(["sudo", "-n", "setpriv", "--reuid=<B>", "--regid=<B>", "--clear-groups", "sh", "-c", "echo $$; exec sleep 600"], stdout=PIPE)`; read the pid line; read field 22 of `/proc/<pid>/stat` (after the last `)`) as `start_ticks`; `create_time = btime + start_ticks / os.sysconf("SC_CLK_TCK")` with `btime` from `/proc/stat`.
- `write_owner` preset `foreign_live`: `{**ctx.local_owner, "pid": pid, "start_ticks": start_ticks, "create_time": create_time}`, where a field stays `null` if it is `null` in `ctx.local_owner` (as the `local_dead` preset does).
- Step `foreign_process_kill`: `sudo -n kill -KILL <pid>`; wait for the `sudo` child (it exits with the same signal; that is not an error); wait until `/proc/<pid>` is gone.
- Step attribute `"procfs": "hidepid"` on `acquire`: `run_driver_json` gets an optional argv prefix. The prefix is:

```python
_EXEC_WITH_ENV = ("import json,os,sys; "
                  "os.execvpe(sys.argv[2], sys.argv[2:], json.load(open(sys.argv[1], encoding='utf-8')))")
_HIDEPID_SH = ('mount -t proc -o hidepid=2 proc /proc && uid=$1 && gid=$2 && shift 2 && '
               'exec setpriv --reuid="$uid" --regid="$gid" --init-groups "$@"')
prefix = ["sudo", "-n", "unshare", "--mount", "sh", "-c", _HIDEPID_SH, "sh", str(os.getuid()), str(os.getgid()),
          sys.executable, "-I", "-c", _EXEC_WITH_ENV, env_file]      # then *driver.argv, *args
```

  `env_file` is `_scrubbed_env()` as JSON in a file of mode 0600, in a temporary directory outside the scenario root, written once per run. `sudo` resets the environment and replaces `PATH`; the launcher restores the runner's own environment after the switch back to the invoking uid, so no value appears on a command line and nothing depends on the sudoers environment policy.
- Capability `linux_hidepid_two_uid`, probed in `_probe_host_capabilities` (which gains the driver as a parameter). All of: Linux; kernel release at least 5.8 (before that, `hidepid` belonged to the whole pid namespace, so the mount would change the host's `/proc`; do not run the trial on such a kernel); `os.geteuid() != 0`; `sudo`, `unshare`, `setpriv` and `mount` on `PATH`; `sudo -n true` exits 0; trial one: prefix + `["sh", "-c", "test ! -e /proc/1"]` exits 0; trial two: prefix + driver `meta` prints valid JSON.
- CI (`.github/workflows/ci.yml`, job `conformance`): add `linux_hidepid_two_uid` to the `capabilities` list of the `ubuntu-latest` leg. GitHub's hosted Linux runners have what the capability needs (a non-root user with passwordless sudo, util-linux, a 6.x kernel); real root is used, so the restriction on unprivileged user namespaces does not apply. macOS and Windows legs skip the scenario. A root-only container skips it too, and says so in the skip list.
- Per layer: #9 runs it with the Python driver. #11 and #12 add nothing to the scenario; their drivers run it because the Linux leg requires the capability. If a port's driver cannot pass it, that is a finding in that port, not a reason to add it to `parity_classes.DECLINED_SCENARIOS`.

Residual risk: not run on a real GitHub runner yet. If the first CI run shows a difference in `sudo` or `unshare` behaviour, fix the prefix; do not drop the requirement. **Update:** the coordinator reports the scenario green on a GitHub-hosted runner with the Python driver (layers #8 and #9 pushed); I have not seen that run myself. The TypeScript and Rust drivers meet it in #11 and #12.

Also in #9 (#9 B7): rename the scenario `boot-id-mismatch-non-local-unknown` to `boot-id-non-uuid-mismatch-unknown` (it tests a boot ID that is not a UUID, on a local file system) and update every reference (ledger rows, `parity_classes.py`, docs).

Not added, with reasons:

- **A sticky-parent two-uid scenario.** Probed here: with a lock owned by another uid, in a parent of mode 1777 and also 0777, the waiter never reaches the sticky guard. The cross-user wait refusal fires first (`locking.py:2431-2443`, `PermissionError ... it belongs to uid <B>, who could not release it while this process waits`; TypeScript the same with `EACCES`). Reaching the sticky guard needs a root-owned sticky parent, a shared group, umask 002 and a group-writable sidecar: three more privileged runner steps, for a guard whose only part not under test is one mode bit. That bit gets a unit test instead (7.2, 7.3). Python already uses a real 1777 directory (`test_guard_9_sticky_parent_cross_user_reclaim_guard`), and TypeScript reads the bit above the seam (`parentIsSticky`, `fs.ts:1216`).
- **The negative side of the local-file-system gate as a Tier 2 scenario.** A CI runner has no non-local file system. It is covered by the unit tests below and by the network-file-system harness of #13 (`--expect-non-local`, all three languages).

### 7.2 Rust: smallest seam and tests. Owner #12

Each row is one small function extracted from existing code, called by the real path with real inputs, and a test that the listed mutant fails. No new trait.

| Extract (in `liveness.rs` unless noted) | Real caller | Tests | Mutant of #12 B1 or B4 it fails |
| --- | --- | --- | --- |
| `classify_kill(rc: i32, errno: Option<i32>) -> PidProbeState` | `posix_kill_probe` (`:932`) | table: `(0, _)` Alive; `EPERM` Alive; `ESRCH` Dead; other Unknown. Real calls: `posix_kill_probe(1)` is Alive; `posix_kill_probe(i32::MAX as u32)` is Dead | `EPERM` maps to Dead (`:944`) |
| `platform_pid_info_at(proc_root: &Path, pid, procfs_known_own, need_create_time)` | `platform_pid_info` (`:718`) with `/proc` | a proc root without `<pid>/stat` gives `None`; with a fixture `stat` line gives alive with its ticks | unreadable stat reads as "not alive" (`:730`) |
| `pid_identity_from(plat, pid, expected_create_time, expected_start_ticks, info, kill: impl FnOnce() -> PidProbeState)` | `pid_identity_live` (`:949`) | `info = None` and `kill` Alive: never Dead, and `kill` was called; `info = None` and `kill` Dead: Dead; `info = Some((true, ..))`: `kill` not called | the fallback to `kill` is dropped or inverted |
| `local_timens_at(proc_root: &Path)` | `local_timens` (`:677`) with `/proc` | no `ns/time` entries: `Some("")`; a regular file at `thread-self/ns/time` (`read_link` fails with `EINVAL`, also as root): `None`; a symlink: its target | a read error other than "not found" is ignored (`:687`) |
| `fs.rs`: `is_verified_local_linux_with(path, magic: impl Fn(&Path) -> Option<u64>, fstype: impl Fn(&Path) -> Option<String>)` | `RealFs::is_verified_local_filesystem` (`:1618`) | local magic with fstype `nfs4`: false; local magic with no fstype: false; local magic with `ext4`: true; non-local magic: false and `fstype` not called | the mountinfo cross-check always true (`:1629`) |
| `probe_owner_liveness_with(owner, scope, token_utc, is_local_fs: impl FnOnce() -> bool, boot_time_utc: impl FnOnce() -> Option<f64>, pid_identity: impl FnOnce() -> PidIdentityVerdict) -> Option<bool>`; it passes `is_local_fs()` as the first argument of `protocol::evaluate_earlier_boot` in place of the literal `true` | `RealLiveness::probe_owner_liveness` (`:1087-1142`) | earlier-boot owner, `is_local_fs` false: `None`; true with a token before boot: `Some(false)`; no lock path: `None`; same-boot owner with `pid_identity` Unknown, Dead, Verified: `None`, `Some(false)`, `Some(true)` | the earlier-boot file-system gate removed (`:1130`) |
| `fs.rs`: nothing extracted | `fsync_fd_if_supported`, `checked_close_guard` (`:1845`), `parent_is_sticky` (`:1702`) | `fsync_fd_if_supported(i32::MAX)` and `checked_close_guard(FdGuard::new(i32::MAX))` return `EBADF` (a number that cannot be open; never a closed and possibly reused descriptor); a `cfg(test)` counter in the real `fsync` path shows one call for a staged write with `fsync = true` and none with `false`; `parent_is_sticky` is true under a real 1777 directory and false under 0755 | #12 B4: fsync skipped; close result ignored; sticky bit not read |

The wiring that stays outside unit tests is one line per row (the real caller passing real inputs). The hidepid scenario covers the first three rows end to end; the network-file-system harness of #13 covers the gate.

The fault handlers at `fault_tests.rs:2293-2313`, `:2382-2407`, `:2505`, `:2539-2564` keep using `FakeLiveness` for Layer 3 behaviour. Their ledger rows name the new unit tests as the native tests for the Python liveness tests (section 8, rule 6), so the mapping no longer points at a handler that only states the conclusion.

Not now: a periodic mutation-testing job (for example `cargo mutants` on `liveness.rs` and `fs.rs`) would guard this mechanically. It needs a new pinned tool under the supply-chain rules. Deferred to a bead.

### 7.3 TypeScript: tests after the seam move. Owner #11

With section 6.1 the fault runtime supplies raw facts, so these run production code down to the raw call:

| Raw facts injected | Expected | Mutant of #11 B2 it fails |
| --- | --- | --- |
| `kill0` throws `EPERM`; reading `/proc/<pid>/stat` throws `ENOENT` | `probeOwnerLiveness` is not `false`; acquire with `timeoutMs: 0` rejects with `holderState === "unknown"`; the owner file is untouched | `EPERM` gives "dead" (`fs.ts:883-885`); unreadable stat gives "not alive" (`:852-856`) |
| `kill0` throws `ESRCH`, stat `ENOENT` | reclaimed | (control) |
| `readlink` of `/proc/thread-self/ns/time` throws `EACCES` | own `timens` unknown, so a recorded owner is `unknown` (existing fault `linux-timens-enoent-vs-eacces`, now through raw facts) | timens error ignored |
| `statfsMagic` local, mountinfo row `nfs4` for the mount | `isVerifiedLocalFilesystem(ops, path) === false` | classifier always true (`fs.ts:759-768`) |
| earlier-boot owner, facts of a non-local file system | `probeOwnerLiveness === null` | earlier-boot gate removed (`liveness.ts:409`) |

These are the handlers of the existing catalog faults `linux-hidepid2-and-ntp-btime-immune`, `linux-timens-enoent-vs-eacces` and `linux-boot-id-bind-mount-rejected`, rewritten to inject errnos and file content, plus one new file `tests/liveness_raw_facts.test.ts` for the rows that have no catalog fault.

#11 B9, as suggested: one test on a real temporary directory with `vi.spyOn(fs, "fsyncSync")` (possible because `src/fs.ts` uses the default import of `node:fs`): an acquire with `fsync: true` calls it at least once with the descriptor of the staged owner file; with `fsync: false` it is not called.

### 7.4 Python. Owner #8

Python's tests already fail all of these mutants (the findings say so, and its sticky test uses a real directory). Nothing to add beyond the tests of sections 1, 2 and 4.
