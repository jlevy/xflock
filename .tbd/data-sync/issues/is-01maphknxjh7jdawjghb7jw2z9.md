---
type: is
id: is-01maphknxjh7jdawjghb7jw2z9
title: "Design: TypeScript strategy on Windows"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:01.713Z
updated_at: 2026-12-27T16:39:28.966Z
closed_at: 2026-12-27T16:39:28.966Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 10. TypeScript strategy (bead xf-zdkt)

Decision: **confirm** pure, zero-dependency TypeScript for 0.1.0, full on Linux and macOS and limited on Windows, with the conditions below. One clause of the bead is dropped: "leaving optional napi-rs cleanly pluggable under Layer 1 later without changing public API".

### Why confirm

- Zero install cost is the product for this audience: no binary download, no install script, nothing to build.
- A third independent implementation is what exposed the specification gaps of this round (`EINTR`, duplicate keys, the `boot:` grammar, the retire receipt).
- On Linux and macOS it passes the same Tier 1, 2 and 3 suites as the other two ports.
- Every Windows limit fails toward the first safety priority. A TypeScript process on Windows can never judge a holder dead (section 6.4), so it can never take a lock that is held. What is lost is part of the second priority: a TypeScript waiter on Windows does not reclaim a dead owner's lock. Python and Rust waiters do; condition 5 checks that this includes a lock left by a dead TypeScript holder.

### Limits that are accepted for 0.1.0

Windows (the list of `typescript/README.md:109-125`, plus two from this round):

- Liveness is always `unknown`: no reclaim of a dead owner by a TypeScript waiter, and timeouts report `holderState: "unknown"`.
- Two concurrent releases of the same token on NTFS are not guaranteed a single winner (matrix row 1).
- Reparse points that Node does not report as symbolic links are not detected, and owner records are not opened through a no-follow handle.
- One `reg.exe` run per acquire for the machine ID (section 6.4).
- A drive-relative path on another drive (`D:name` while the working directory is on `C:`) is refused (section 5.2).

All platforms:

- A relative lock path is refused when the working directory cannot be named in UTF-8, and no lock path that is not valid UTF-8 can be given at all (section 5.3).
- On macOS, identity comes from system utilities; a stalled utility blocks the calling thread for up to 5 s (section 6.3).
- On network file systems the client clock must be within the 300 s retention of the server's (#11 B12).
- A worker that is terminated while it holds a lock leaves the lock held until the process exits (#11 B19).

### Conditions (all inside this stack)

1. The safety fixes of #11 land: B1, B3, B5 (section 5), B4 with B10 (section 11.3), B6 (section 1), B11 (section 2).
2. The probes are fixed and the seam is moved: B7, B8, B13, B27 (section 6), with the raw-fact tests of section 7.3.
3. The two macOS assertions of #11 B18 (section 11.3) are green on the macOS CI leg. The first one is a safety condition, not a nicety: TypeScript reads a process start time from `/bin/ps -o lstart=` and parses it as UTC, relying on `TZ=UTC` in the child's environment. If `ps` ignored `TZ`, then west of UTC a TypeScript holder would record a start time hours too early, and Python and Rust would judge the live holder dead (`_protocol._evaluate_pid_probe`: a recorded `create_time` more than 1 s before the actual one is `dead` outside Linux); east of UTC a TypeScript waiter would do the same to a live Python or Rust holder. Nobody has run this on a Mac. If the assertion fails, stop and report; the safe fallback is that TypeScript neither writes nor compares `create_time` on macOS, so that a live process with the recorded PID always counts as the holder.
4. The documents promise only what exists. Replace the "optional native Layer 1 backend remains pluggable" wording in `conformance/fs-policy-matrix.md` (preamble lines 9 to 13, rows 1 and 13), `typescript/README.md` (the Windows paragraph), and the three source comments that mention `napi-rs` (two in `typescript/src/fs.ts` or wherever the seam move put them, one in `locking.ts`) with: the Windows limits are properties of the pure-Node package; if Windows users come to need reclaim or single-winner release, that is a separate native package. No public hook exists to remove: `FsOps` is not exported from `index.ts`. The three optional `FsOps` members stay for now (section 6.1). Owner #13 for the matrix, #11 for the README and comments.
5. TypeScript joins the Windows Tier 2 parity and interop run, with the scenarios it cannot pass by design listed one by one (#11 B22, section 11.3). This is the only check that a lock left by a dead TypeScript holder on Windows is reclaimed by Python and Rust. That depends on the three ports agreeing on the machine ID and the boot ID, which TypeScript reads through `reg.exe` and the uptime clock and the others through the Win32 API.
6. The README lists every limit above (#11 for the text that exists there, #13 for the final wording).

### When to revisit

- A user need for dead-owner reclaim by TypeScript waiters on Windows.
- Condition 3 failing, or the macOS utilities proving unreliable in practice. The answer then is the Windows treatment for macOS (liveness `unknown`), which is still safe.
