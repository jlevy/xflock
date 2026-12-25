import fs from "node:fs";
import path from "node:path";

import { expect } from "vitest";

import {
  type StatInfo,
  fsyncIfSupported,
  getErrnoCode,
  makeErrnoError,
  readRegularFile,
} from "../src/fs.js";
import {
  clearIdentityCache,
  linuxBootIdIsAuthentic,
  localTimens,
  probeOwnerLiveness,
} from "../src/liveness.js";
import {
  acquireXflockSyncWithOps,
  acquireXflockWithOps,
  inspectLockPathGen,
  pruneExpiredSidecarsSync,
  releaseXflockSyncWithOps,
  retireReceiptAgeS,
} from "../src/locking.js";
import {
  INITIAL_PIDNS,
  LockTimeoutError,
  MAX_OWNER_BYTES,
  TIMENS_UNSUPPORTED,
  locktmpDir,
  newLockToken,
  ownerFilename,
  validateLockPath,
} from "../src/protocol.js";
import {
  TEST_BOOT_UUID,
  TEST_MACHINE_ID_HASH,
  TEST_SELF_CREATE_TIME,
  TEST_SELF_START_TICKS,
  TEST_TIMENS,
  createFaultRuntime,
  patchStat,
  writeOwnerFile,
} from "./fault_helpers.js";

export type FaultHandler = () => Promise<void> | void;

export const FAULT_HANDLERS_CORE: Readonly<Record<string, FaultHandler>> = {
  // ==== inspection (4) ====

  "timeout-holder-state-contended-or-invalid": () => {
    const rt = createFaultRuntime({
      fsOverrides: {
        rename(src, dst) {
          if (dst.endsWith("changing.lock")) {
            throw makeErrnoError("EEXIST", "contended", dst);
          }
          rt.baseFs.rename(src, dst);
        },
      },
    });
    try {
      const changing = path.join(rt.rootDir, "changing.lock");
      try {
        acquireXflockSyncWithOps(changing, { timeoutMs: 0 }, rt.ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("contended");
        expect(te.holderToken).toBeNull();
      }

      const invalidDir = path.join(rt.rootDir, "invalid.lock");
      fs.mkdirSync(invalidDir);
      fs.writeFileSync(path.join(invalidDir, "foreign.txt"), "data");
      try {
        acquireXflockSyncWithOps(invalidDir, { timeoutMs: 0 }, rt.ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("invalid");
        expect(te.holderToken).toBeNull();
      }
    } finally {
      rt.cleanup();
    }
  },

  "local-stale-inspection-race-absent": () => {
    let firstRead = true;
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "race.lock");
      const tok = writeOwnerFile(lockPath);
      const ownerPath = path.join(lockPath, ownerFilename(tok));
      const raceOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p === ownerPath && firstRead) {
              firstRead = false;
              fs.unlinkSync(ownerPath);
              fs.rmdirSync(lockPath);
              throw makeErrnoError("ENOENT", "vanished", p);
            }
            return rt.ops.fs.open(p, flags, mode);
          },
        },
      };
      const gen = inspectLockPathGen(raceOps, lockPath);
      const insp = gen.next().value;
      expect(insp).toMatchObject({ kind: "absent" });
    } finally {
      rt.cleanup();
    }
  },

  "in-flight-inspection-transition-and-mismatches": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "inflight.lock");
      const tok = writeOwnerFile(lockPath);
      const ownerPath = path.join(lockPath, ownerFilename(tok));

      // Case 1: owner vanishes between listdir and open while dir stays empty -> re-lists as empty.
      let vanishedOnce = false;
      const ops1 = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p === ownerPath && !vanishedOnce) {
              vanishedOnce = true;
              fs.unlinkSync(ownerPath);
              throw makeErrnoError("ENOENT", "gone", p);
            }
            return rt.ops.fs.open(p, flags, mode);
          },
        },
      };
      expect(inspectLockPathGen(ops1, lockPath).next().value).toMatchObject({ kind: "empty" });

      // Case 2: stale READDIR keeps listing vanished entry -> safe rmdir clears it to absent.
      const staleOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir(p: string) {
            if (p === lockPath) {
              return [ownerFilename(tok)];
            }
            return rt.ops.fs.readdir(p);
          },
        },
      };
      expect(inspectLockPathGen(staleOps, lockPath).next().value).toMatchObject({ kind: "absent" });
      expect(fs.existsSync(lockPath)).toBe(false);

      // Case 3: token mismatch fails closed as unexpected/invalid.
      const mismatchDir = path.join(rt.rootDir, "mismatch.lock");
      const otherTok = newLockToken();
      const realTok = writeOwnerFile(mismatchDir, { token: otherTok });
      const wrongFile = path.join(mismatchDir, ownerFilename(newLockToken()));
      fs.renameSync(path.join(mismatchDir, ownerFilename(realTok)), wrongFile);
      expect(inspectLockPathGen(rt.ops, mismatchDir).next().value).toMatchObject({
        kind: "unexpected",
      });

      // Case 4: multi-entry dir fails closed as unexpected.
      const multiDir = path.join(rt.rootDir, "multi.lock");
      writeOwnerFile(multiDir);
      writeOwnerFile(multiDir);
      expect(inspectLockPathGen(rt.ops, multiDir).next().value).toMatchObject({
        kind: "unexpected",
      });
    } finally {
      rt.cleanup();
    }
  },

  "inspection-io-error-reports-unknown": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "emfile.lock");
      const tok = writeOwnerFile(lockPath);
      const ownerPath = path.join(lockPath, ownerFilename(tok));
      const emfileOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p === ownerPath) {
              throw makeErrnoError("EMFILE", "too many open files", p);
            }
            return rt.ops.fs.open(p, flags, mode);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, emfileOps);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("unknown");
        expect(te.holderToken).toBeNull();
        expect(te.message).toContain("do not delete");
      }
    } finally {
      rt.cleanup();
    }
  },

  // ==== posix_compat (6) ====

  "posix-eacces-eperm-cross-user-hint": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "eacces.lock");
      // Persistent EACCES on absent lock raises PermissionError with cross-user hint.
      const opsAbsent = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === lockPath) {
              throw makeErrnoError("EACCES", "permission denied", dst);
            }
            rt.ops.fs.rename(src, dst);
          },
        },
      };
      expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 50 }, opsAbsent)).toThrow(
        /umask 002/,
      );

      // EACCES on same-UID held lock waits as contention and times out.
      writeOwnerFile(lockPath, { owner: { pid: 4242, start_ticks: TEST_SELF_START_TICKS } });
      const opsHeld = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            return patchStat(st, { uid: 1000 });
          },
          rename(src: string, dst: string) {
            if (dst === lockPath) {
              throw makeErrnoError("EACCES", "permission denied", dst);
            }
            rt.ops.fs.rename(src, dst);
          },
        },
      };
      expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, opsHeld)).toThrow(
        LockTimeoutError,
      );
    } finally {
      rt.cleanup();
    }
  },

  "contender-fails-fast-on-other-users-lock": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "otheruid.lock");
      writeOwnerFile(lockPath, { owner: { pid: 4242, start_ticks: TEST_SELF_START_TICKS } });
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            if (p === lockPath) {
              return patchStat(st, { uid: 2000, gid: 1000 });
            }
            return patchStat(st, { uid: 1000, gid: 1000, mode: st.mode | 0o070 });
          },
          rename(src: string, dst: string) {
            if (dst === lockPath) {
              throw makeErrnoError("EACCES", "denied", dst);
            }
            rt.ops.fs.rename(src, dst);
          },
        },
      };
      expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 1000 }, ops)).toThrow(
        /belongs to uid 2000/,
      );
      expect(fs.existsSync(locktmpDir(lockPath))).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "waiter-fails-fast-when-shutting-out-other-user-holder": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "shutout.lock");
      writeOwnerFile(lockPath, { owner: { pid: 4242, start_ticks: TEST_SELF_START_TICKS } });
      const lt = locktmpDir(lockPath);

      // Without ACL xattr and with restrictive 0o700 mode -> fails fast with EACCES.
      const opsDeny = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            if (p === lockPath) {
              return patchStat(st, { uid: 2000, gid: 2000 });
            }
            if (p === lt) {
              return patchStat(st, { uid: 1000, gid: 1000, mode: 0o040700 });
            }
            return patchStat(st, { uid: 1000, gid: 1000 });
          },
          listxattr: () => [],
        },
      };
      expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 100 }, opsDeny)).toThrow(
        /could not release it while this process waits/,
      );
      expect(fs.existsSync(lt)).toBe(false);

      // With POSIX ACL xattr present -> waiter proceeds and times out cleanly instead of EACCES.
      const opsAcl = {
        ...opsDeny,
        fs: {
          ...opsDeny.fs,
          listxattr: () => ["system.posix_acl_access"],
        },
      };
      expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, opsAcl)).toThrow(
        LockTimeoutError,
      );
    } finally {
      rt.cleanup();
    }
  },

  "flush-ignores-only-unsupported-errnos": () => {
    for (const code of ["EINVAL", "ENOTSUP", "EOPNOTSUPP", "ENOSYS"]) {
      const rt = createFaultRuntime({
        fsOverrides: {
          fsync() {
            throw makeErrnoError(code, `unsupported ${code}`);
          },
        },
      });
      try {
        expect(() => {
          fsyncIfSupported(rt.ops, 1);
        }).not.toThrow();
      } finally {
        rt.cleanup();
      }
    }
    for (const code of ["EIO", "ENOSPC", "EDQUOT", "EBADF"]) {
      const rt = createFaultRuntime({
        fsOverrides: {
          fsync() {
            throw makeErrnoError(code, `hard failure ${code}`);
          },
        },
      });
      try {
        expect(() => {
          fsyncIfSupported(rt.ops, 1);
        }).toThrow(/hard failure/);
      } finally {
        rt.cleanup();
      }
    }
    // Windows FlushFileBuffers: Win32 1 & 50 ignored, 5 & 21 propagate.
    for (const we of [1, 50]) {
      const rt = createFaultRuntime({
        platform: "win32",
        fsOverrides: {
          fsync() {
            const err = makeErrnoError("EIO", `win32 ${we}`);
            err.winerror = we;
            throw err;
          },
        },
      });
      try {
        expect(() => {
          fsyncIfSupported(rt.ops, 1);
        }).not.toThrow();
      } finally {
        rt.cleanup();
      }
    }
    for (const we of [5, 21]) {
      const rt = createFaultRuntime({
        platform: "win32",
        fsOverrides: {
          fsync() {
            const err = makeErrnoError("EIO", `win32 ${we}`);
            err.winerror = we;
            throw err;
          },
        },
      });
      try {
        expect(() => {
          fsyncIfSupported(rt.ops, 1);
        }).toThrow(/win32/);
      } finally {
        rt.cleanup();
      }
    }
  },

  "root-holder-not-shut-out-of-waiter-locktmp": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "rootheld.lock");
      writeOwnerFile(lockPath, { owner: { pid: 4242, start_ticks: TEST_SELF_START_TICKS } });
      const lt = locktmpDir(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            if (p === lockPath) {
              return patchStat(st, { uid: 0, gid: 0 });
            }
            if (p === lt) {
              return patchStat(st, { uid: 1000, gid: 1000, mode: 0o040700 });
            }
            return patchStat(st, { uid: 1000, gid: 1000 });
          },
        },
      };
      // Must NOT raise EACCES shutout because root (uid 0) can always write into .locktmp.
      expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, ops)).toThrow(
        LockTimeoutError,
      );
    } finally {
      rt.cleanup();
    }
  },

  "bsd-nofollow-emlink-eftype-symlink-refusal": () => {
    for (const code of ["EMLINK", "EFTYPE"]) {
      const rt = createFaultRuntime({
        fsOverrides: {
          open(p) {
            throw makeErrnoError(code, `symlink refusal ${code}`, p);
          },
        },
      });
      try {
        const res = readRegularFile(rt.ops, path.join(rt.rootDir, "sym.json"), MAX_OWNER_BYTES);
        expect(res).toEqual({ status: "invalid", data: null });
      } finally {
        rt.cleanup();
      }
    }
  },

  // ==== pruning (4) ====

  "pruned-stage-dir-refresh-and-recovery": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "refresh.lock");
      const holderTok = writeOwnerFile(lockPath, {
        owner: { pid: 4242, start_ticks: TEST_SELF_START_TICKS },
      });
      let touches = 0;
      let attempts = 0;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lutimes(p: string, a: number, m: number) {
            if (path.basename(p).startsWith("stage-")) {
              touches += 1;
              if (touches === 2) {
                // Simulate concurrent pruner removing the stage dir.
                fs.rmSync(p, { recursive: true, force: true });
                throw makeErrnoError("ENOENT", "pruned", p);
              }
            }
            rt.baseFs.lutimes(p, a, m);
          },
          rename(src: string, dst: string) {
            attempts += 1;
            if (attempts === 4) {
              // Release holder after stage refresh & restage occurred.
              fs.rmSync(lockPath, { recursive: true, force: true });
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      // Use a long pollInterval so virtual clock crosses the 75s refresh interval twice.
      const lease = acquireXflockSyncWithOps(
        lockPath,
        { timeoutMs: 300_000, pollIntervalMs: 80_000, fsync: false },
        ops,
      );
      expect(lease.token).not.toBe(holderTok);
      expect(touches).toBeGreaterThanOrEqual(2);
      expect(lease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "interrupted-stage-prune-detaches-first": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "detach.lock");
      const lt = locktmpDir(lockPath);
      const stTok = newLockToken();
      const stageDir = path.join(lt, `stage-${stTok}`);
      const oldTime = rt.clock.nowMs() / 1000 - 600;
      writeOwnerFile(stageDir, { token: stTok, mtimeS: oldTime });

      // Interrupt pruner immediately after unlinking owner file inside clean-<id>/.
      const interruptedOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          unlink(p: string) {
            rt.baseFs.unlink(p);
            if (p.includes("clean-")) {
              throw makeErrnoError("EIO", "simulated pruner crash", p);
            }
          },
        },
      };
      pruneExpiredSidecarsSync(lockPath, 300, {
        nowS: rt.clock.nowMs() / 1000,
        ops: interruptedOps,
      });

      // Because stage-<tok> was renamed to clean-<id> BEFORE unlink, stage-<tok> is gone!
      expect(fs.existsSync(stageDir)).toBe(false);
      // A paused acquirer attempting rename(stageDir, lockPath) fails ENOENT (never publishes empty dir!).
      expect(() => {
        fs.renameSync(stageDir, lockPath);
      }).toThrow();
      expect(fs.existsSync(lockPath)).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "detach-first-clean-dir-stage-pruning": () => {
    const trace: string[] = [];
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "order.lock");
      const lt = locktmpDir(lockPath);
      const stTok = newLockToken();
      const stageDir = path.join(lt, `stage-${stTok}`);
      writeOwnerFile(stageDir, { token: stTok, mtimeS: rt.clock.nowMs() / 1000 - 600 });

      const tracingOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            trace.push(`rename:${path.basename(src)}->${path.basename(dst)}`);
            rt.baseFs.rename(src, dst);
          },
          unlink(p: string) {
            trace.push(`unlink:${path.basename(path.dirname(p))}/${path.basename(p)}`);
            rt.baseFs.unlink(p);
          },
          rmdir(p: string) {
            trace.push(`rmdir:${path.basename(p)}`);
            rt.baseFs.rmdir(p);
          },
        },
      };
      const pruned = pruneExpiredSidecarsSync(lockPath, 300, {
        nowS: rt.clock.nowMs() / 1000,
        ops: tracingOps,
      });
      expect(pruned).toBe(true);
      const renameIdx = trace.findIndex(
        (e) => e.startsWith("rename:stage-") && e.includes("->clean-"),
      );
      const unlinkIdx = trace.findIndex(
        (e) => e.startsWith("unlink:clean-") && e.includes("owner-"),
      );
      const rmdirIdx = trace.findIndex((e) => e.startsWith("rmdir:clean-"));
      expect(renameIdx).toBeGreaterThanOrEqual(0);
      expect(unlinkIdx).toBeGreaterThan(renameIdx);
      expect(rmdirIdx).toBeGreaterThan(unlinkIdx);
    } finally {
      rt.cleanup();
    }
  },

  "owner-mode-0664-retire-max-mtime-ctime": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "mode.lock");
      let openedMode: number | undefined;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p.includes("owner-") && mode !== undefined) {
              openedMode = mode;
            }
            return rt.baseFs.open(p, flags, mode);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
      expect(openedMode).toBe(0o664);
      expect(lease.releaseSync()).toBe(true);

      // Verify POSIX retire receipt age uses max(mtime, ctime): old mtime + fresh ctime is NOT expired.
      const nowS = rt.clock.nowMs() / 1000;
      const lt = locktmpDir(lockPath);
      fs.mkdirSync(lt, { recursive: true });
      const retName = `retire-${newLockToken()}.json`;
      const retPath = path.join(lt, retName);
      fs.writeFileSync(retPath, "");
      const fakeStat = patchStat(rt.baseFs.lstat(retPath), {
        mtimeMs: (nowS - 900) * 1000,
        ctimeMs: (nowS - 10) * 1000,
      });
      expect(retireReceiptAgeS(rt.ops, fakeStat, nowS)).toBeCloseTo(10, 1);
      const opsStat = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            return p === retPath ? fakeStat : st;
          },
        },
      };
      const pruned = pruneExpiredSidecarsSync(lockPath, 300, { nowS, ops: opsStat });
      expect(pruned).toBe(false);
      expect(fs.existsSync(retPath)).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  // ==== reclaim_liveness (10) ====

  "timeout-uninspectable-pid-never-dead": () => {
    const rt = createFaultRuntime({
      fsOverrides: {
        platformPidInfo(p) {
          if (p === 4242) {
            return {
              alive: true,
              createTime: TEST_SELF_CREATE_TIME,
              startTicks: TEST_SELF_START_TICKS,
            };
          }
          // hidepid=2 hides /proc/<pid>/stat
          return null;
        },
        killZero(p) {
          // EPERM proves process exists -> alive (unverified)
          return p === 8888 ? "alive" : "dead";
        },
      },
    });
    try {
      const lockPath = path.join(rt.rootDir, "hidepid.lock");
      const tok = writeOwnerFile(lockPath, {
        owner: { pid: 8888, start_ticks: 1n, create_time: 100.0 },
      });
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, reclaimDead: true }, rt.ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("unknown");
        expect(te.holderToken).toBe(tok);
        expect(te.message).toContain("releaseXflock");
      }
    } finally {
      rt.cleanup();
    }
  },

  "timeout-dead-holder-unreclaimed-reason": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "deadunreclaimed.lock");
      const tok = writeOwnerFile(lockPath, { owner: { pid: 77777 } });
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            if (p === lockPath) {
              return patchStat(st, { uid: 2000, gid: 1000 });
            }
            return patchStat(st, { uid: 1000, gid: 1000, mode: st.mode | 0o070 });
          },
          stat(p: string) {
            const st = rt.baseFs.stat(p);
            if (p === rt.rootDir) {
              return patchStat(st, { mode: st.mode | 0o1000 }); // sticky parent -> denied
            }
            return st;
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, reclaimDead: true }, ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("dead");
        expect(te.holderToken).toBe(tok);
        expect(te.message).toContain("permission denied");
        expect(te.message).toContain("releaseXflock");
      }
    } finally {
      rt.cleanup();
    }
  },

  "aba-two-waiters-reclaim": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "aba.lock");
      const deadTok = writeOwnerFile(lockPath, { owner: { pid: 77777 } });
      // Winner reclaims deadTok and installs successor S right before loser executes retire rename.
      let successorToken = "";
      let loserIntercepted = false;
      const loserOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (!loserIntercepted && src === path.join(lockPath, ownerFilename(deadTok))) {
              loserIntercepted = true;
              // Simulate winner reclaiming deadTok & acquiring successor S (live pid 4242).
              const winnerLease = acquireXflockSyncWithOps(
                lockPath,
                { timeoutMs: 0, reclaimDead: true, fsync: false },
                rt.ops,
              );
              successorToken = winnerLease.token;
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(
          lockPath,
          { timeoutMs: 0, reclaimDead: true, fsync: false },
          loserOps,
        ),
      ).toThrow(LockTimeoutError);
      expect(loserIntercepted).toBe(true);
      // Successor S must remain completely intact!
      expect(fs.existsSync(path.join(lockPath, ownerFilename(successorToken)))).toBe(true);
      expect(releaseXflockSyncWithOps(lockPath, { token: successorToken }, rt.ops)).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "linux-hidepid2-and-ntp-btime-immune": () => {
    // 1. hidepid=2: /proc/<pid>/stat unavailable (null), killZero returns alive -> alive (not dead).
    const rtHide = createFaultRuntime({
      fsOverrides: {
        platformPidInfo: () => null,
        killZero: () => "alive",
      },
    });
    try {
      const verdict = probeOwnerLiveness(rtHide.ops, {
        host: "fault-host.local",
        pid: 9999,
        machine_id: TEST_MACHINE_ID_HASH,
        boot_id: TEST_BOOT_UUID,
        pidns: INITIAL_PIDNS,
        timens: TEST_TIMENS,
        start_ticks: 100n,
        create_time: 1000.0,
      });
      expect(verdict).toBe(true);
    } finally {
      rtHide.cleanup();
    }

    // 2. NTP btime step: live create_time jumped +3600s, but start_ticks still equals 500n -> alive!
    const rtNtp = createFaultRuntime({
      fsOverrides: {
        platformPidInfo: () => ({ alive: true, createTime: 9_999_999.0, startTicks: 500n }),
      },
    });
    try {
      const verdict = probeOwnerLiveness(rtNtp.ops, {
        host: "fault-host.local",
        pid: 9999,
        machine_id: TEST_MACHINE_ID_HASH,
        boot_id: TEST_BOOT_UUID,
        pidns: INITIAL_PIDNS,
        timens: TEST_TIMENS,
        start_ticks: 500n,
        create_time: 1000.0,
      });
      expect(verdict).toBe(true);
    } finally {
      rtNtp.cleanup();
    }
  },

  "reclaim-denial-distinguishes-own-vs-other-uid": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "reclaimuid.lock");
      writeOwnerFile(lockPath, { owner: { pid: 77777 } });
      const sameUidOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat: (p: string) => patchStat(rt.baseFs.lstat(p), { uid: 1000 }),
          rename(src: string, dst: string) {
            if (src.includes("owner-")) {
              throw makeErrnoError("EACCES", "transient", src);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, reclaimDead: true }, sameUidOps);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).message).not.toContain("permission denied; every process");
      }

      const otherUidOps = {
        ...sameUidOps,
        fs: {
          ...sameUidOps.fs,
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            return p === lockPath
              ? patchStat(st, { uid: 2000, gid: 1000 })
              : patchStat(st, { uid: 1000, gid: 1000, mode: st.mode | 0o070 });
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, reclaimDead: true }, otherUidOps);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).message).toContain("permission denied");
      }
    } finally {
      rt.cleanup();
    }
  },

  "sticky-parent-cross-user-reclaim-denied": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "sticky.lock");
      const tok = writeOwnerFile(lockPath, { owner: { pid: 77777 } });
      let retireRenames = 0;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          stat(p: string) {
            const st = rt.baseFs.stat(p);
            return p === rt.rootDir ? patchStat(st, { mode: st.mode | 0o1000 }) : st;
          },
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            return p === lockPath
              ? patchStat(st, { uid: 2000, gid: 1000 })
              : patchStat(st, { uid: 1000, gid: 1000, mode: st.mode | 0o070 });
          },
          rename(src: string, dst: string) {
            if (src.includes("owner-")) {
              retireRenames += 1;
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, reclaimDead: true }, ops),
      ).toThrow(LockTimeoutError);
      expect(retireRenames).toBe(0);
      expect(fs.existsSync(path.join(lockPath, ownerFilename(tok)))).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "linux-boot-id-bind-mount-rejected": () => {
    const baseStat: StatInfo = {
      isDirectory: false,
      isFile: true,
      isSymbolicLink: false,
      isReparsePoint: false,
      mode: 0o100444,
      size: 37,
      dev: 21,
      ino: 99,
      mtimeMs: 0,
      ctimeMs: 0,
      uid: 0,
      gid: 0,
    };

    // Foreign st_dev rejected.
    const rtDev = createFaultRuntime({
      fsOverrides: {
        lstat: () => patchStat(baseStat, { dev: 999 }),
        stat: () => patchStat(baseStat, { isDirectory: true, isFile: false, dev: 21 }),
        readFileBytes: () => Buffer.from("35 28 0:21 / /proc rw - proc proc rw\n"),
      },
    });
    expect(linuxBootIdIsAuthentic(rtDev.ops)).toBe(false);
    rtDev.cleanup();

    // Bind mount listed in mountinfo rejected.
    const rtBind = createFaultRuntime({
      fsOverrides: {
        lstat: () => baseStat,
        stat: () => patchStat(baseStat, { isDirectory: true, isFile: false, dev: 21 }),
        readFileBytes: () =>
          Buffer.from(
            "35 28 0:21 / /proc rw - proc proc rw\n" +
              "91 35 0:21 /fake /proc/sys/kernel/random/boot_id ro - proc proc rw\n",
          ),
      },
    });
    expect(linuxBootIdIsAuthentic(rtBind.ops)).toBe(false);
    rtBind.cleanup();

    // Symlink rejected.
    const rtSym = createFaultRuntime({
      fsOverrides: {
        lstat: () => patchStat(baseStat, { isSymbolicLink: true }),
        stat: () => patchStat(baseStat, { isDirectory: true, isFile: false, dev: 21 }),
        readFileBytes: () => Buffer.from("35 28 0:21 / /proc rw - proc proc rw\n"),
      },
    });
    expect(linuxBootIdIsAuthentic(rtSym.ops)).toBe(false);
    rtSym.cleanup();

    // Unreadable mountinfo rejected.
    const rtErr = createFaultRuntime({
      fsOverrides: {
        lstat: () => baseStat,
        stat: () => patchStat(baseStat, { isDirectory: true, isFile: false, dev: 21 }),
        readFileBytes: () => {
          throw makeErrnoError("EACCES", "unreadable mountinfo");
        },
      },
    });
    expect(linuxBootIdIsAuthentic(rtErr.ops)).toBe(false);
    rtErr.cleanup();

    // Clean /proc mount with unrelated /proc/sys accepted!
    const rtOk = createFaultRuntime({
      fsOverrides: {
        lstat: () => baseStat,
        stat: () => patchStat(baseStat, { isDirectory: true, isFile: false, dev: 21 }),
        readFileBytes: () =>
          Buffer.from(
            "35 28 0:21 / /proc rw - proc proc rw\n" +
              "36 35 0:21 /sys /proc/sys ro - proc proc ro\n",
          ),
      },
    });
    expect(linuxBootIdIsAuthentic(rtOk.ops)).toBe(true);
    rtOk.cleanup();
  },

  "linux-timens-enoent-vs-eacces": () => {
    // 1. thread-self ENOENT -> falls back to self/ns/time.
    const rtFallback = createFaultRuntime({
      fsOverrides: {
        readlink(p) {
          if (p === "/proc/thread-self/ns/time") {
            throw makeErrnoError("ENOENT", "no thread-self", p);
          }
          if (p === "/proc/self/ns/time") {
            return "time:[4026531834]";
          }
          return INITIAL_PIDNS;
        },
      },
    });
    expect(localTimens(rtFallback.ops)).toBe("time:[4026531834]");
    rtFallback.cleanup();

    // 2. Both ENOENT -> TIMENS_UNSUPPORTED ("") matching null owner.timens.
    const rtNoTimens = createFaultRuntime({ timens: "" });
    expect(localTimens(rtNoTimens.ops)).toBe(TIMENS_UNSUPPORTED);
    clearIdentityCache(rtNoTimens.ops);
    expect(
      probeOwnerLiveness(rtNoTimens.ops, {
        host: "fault-host.local",
        pid: 77777,
        machine_id: TEST_MACHINE_ID_HASH,
        boot_id: TEST_BOOT_UUID,
        pidns: INITIAL_PIDNS,
        timens: null,
        start_ticks: 100n,
        create_time: null,
      }),
    ).toBe(false);
    rtNoTimens.cleanup();

    // 3. EACCES -> null, causing liveness to fail closed to null (unknown).
    const rtDenied = createFaultRuntime({ timens: null });
    expect(localTimens(rtDenied.ops)).toBeNull();
    clearIdentityCache(rtDenied.ops);
    expect(
      probeOwnerLiveness(rtDenied.ops, {
        host: "fault-host.local",
        pid: 77777,
        machine_id: TEST_MACHINE_ID_HASH,
        boot_id: TEST_BOOT_UUID,
        pidns: INITIAL_PIDNS,
        timens: null,
        start_ticks: 100n,
        create_time: null,
      }),
    ).toBeNull();
    rtDenied.cleanup();
  },

  "win-wait-for-single-object-still-active-259": () => {
    // Exited Windows process (WAIT_OBJECT_0 even with exit code 259) reported dead by platformPidInfo.
    const rtDead = createFaultRuntime({
      platform: "win32",
      pidns: null,
      timens: null,
      bootId: "boot:1766150000",
      fsOverrides: {
        platformPidInfo: () => ({ alive: false, createTime: null, startTicks: null }),
      },
    });
    expect(
      probeOwnerLiveness(rtDead.ops, {
        host: "fault-host.local",
        pid: 7777,
        machine_id: TEST_MACHINE_ID_HASH,
        boot_id: "boot:1766150000",
        pidns: null,
        timens: null,
        start_ticks: null,
        create_time: 1000.0,
      }),
    ).toBe(false);
    rtDead.cleanup();

    // SYNCHRONIZE denial fallback with unknown exit -> alive (unverified, never false dead).
    const rtDenied = createFaultRuntime({
      platform: "win32",
      pidns: null,
      timens: null,
      bootId: "boot:1766150000",
      fsOverrides: {
        platformPidInfo: () => ({ alive: true, createTime: null, startTicks: null }),
      },
    });
    expect(
      probeOwnerLiveness(rtDenied.ops, {
        host: "fault-host.local",
        pid: 7777,
        machine_id: TEST_MACHINE_ID_HASH,
        boot_id: "boot:1766150000",
        pidns: null,
        timens: null,
        start_ticks: null,
        create_time: 1000.0,
      }),
    ).toBe(true);
    rtDenied.cleanup();
  },

  "sticky-parent-overflowuid": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "overflow.lock");
      const tok = writeOwnerFile(lockPath, { owner: { pid: 77777 } });
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          stat(p: string) {
            const st = rt.baseFs.stat(p);
            return p === rt.rootDir ? patchStat(st, { mode: st.mode | 0o1000 }) : st;
          },
          lstat(p: string) {
            // Both stage and lock have squashed uid 65534 == overflowuid!
            return patchStat(rt.baseFs.lstat(p), { uid: 65534 });
          },
          readFileBytes(p: string) {
            if (p === "/proc/sys/kernel/overflowuid") {
              return Buffer.from("65534\n", "ascii");
            }
            return rt.baseFs.readFileBytes(p);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, reclaimDead: true }, ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("dead");
        expect(te.message).toContain("permission denied");
      }
      expect(fs.existsSync(path.join(lockPath, ownerFilename(tok)))).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  // ==== windows_compat (8) ====

  "win-file-exists-and-eacces-on-non-dir": () => {
    for (const errCode of ["EEXIST", "EACCES"] as const) {
      const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
      try {
        const lockPath = path.join(rt.rootDir, "notdir.lock");
        fs.writeFileSync(lockPath, "regular file");
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            rename(src: string, dst: string) {
              if (dst === lockPath) {
                throw makeErrnoError(errCode, "win32 non-dir", dst);
              }
              rt.baseFs.rename(src, dst);
            },
          },
        };
        try {
          acquireXflockSyncWithOps(lockPath, { timeoutMs: 5000, fsync: false }, ops);
          expect.unreachable();
        } catch (err) {
          expect(getErrnoCode(err)).toBe("ENOTDIR");
        }
        // Failed immediately without sleeping!
        expect(rt.clock.sleeps.length).toBe(0);
      } finally {
        rt.cleanup();
      }
    }
  },

  "win-ntfs-junction-reparse-refused": () => {
    const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
    try {
      const lockPath = path.join(rt.rootDir, "junction.lock");
      fs.mkdirSync(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            if (p === lockPath) {
              return patchStat(st, { isDirectory: true, isReparsePoint: true });
            }
            return st;
          },
          rename(src: string, dst: string) {
            if (dst === lockPath) {
              throw makeErrnoError("EEXIST", "junction exists", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 100, fsync: false }, ops);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("ENOTDIR");
      }
      try {
        releaseXflockSyncWithOps(lockPath, { token: newLockToken() }, ops);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("ENOTDIR");
      }
    } finally {
      rt.cleanup();
    }
  },

  "win-inspect-transient-oserror-and-size-cap": () => {
    const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
    try {
      const lockPath = path.join(rt.rootDir, "winsize.lock");
      const tok = writeOwnerFile(lockPath, {
        owner: { pidns: null, timens: null, start_ticks: null },
      });
      const ownerPath = path.join(lockPath, ownerFilename(tok));

      // Oversized (>64 KiB) fails closed as unexpected/invalid.
      fs.writeFileSync(ownerPath, Buffer.alloc(MAX_OWNER_BYTES + 1, 0x20));
      expect(inspectLockPathGen(rt.ops, lockPath).next().value).toMatchObject({
        kind: "unexpected",
      });

      // Transient error when lock vanishes returns absent (never unexpected).
      const validTok = writeOwnerFile(lockPath, {
        owner: { pidns: null, timens: null, start_ticks: null },
      });
      fs.unlinkSync(ownerPath);
      const vOwnerPath = path.join(lockPath, ownerFilename(validTok));
      const raceOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p === vOwnerPath) {
              fs.rmSync(lockPath, { recursive: true, force: true });
              throw makeErrnoError("EIO", "transient vanish", p);
            }
            return rt.baseFs.open(p, flags, mode);
          },
        },
      };
      expect(inspectLockPathGen(raceOps, lockPath).next().value).toMatchObject({ kind: "absent" });
    } finally {
      rt.cleanup();
    }
  },

  "win-transient-permission-error-retries": () => {
    let renameFails = 2;
    let rmdirFails = 2;
    const rt = createFaultRuntime({
      platform: "win32",
      pidns: null,
      timens: null,
      fsOverrides: {
        rename(src, dst) {
          if (renameFails > 0) {
            renameFails -= 1;
            throw makeErrnoError("EBUSY", "ERROR_SHARING_VIOLATION", dst);
          }
          rt.baseFs.rename(src, dst);
        },
        rmdir(p) {
          if (rmdirFails > 0 && p.endsWith("winretry.lock")) {
            rmdirFails -= 1;
            throw makeErrnoError("EACCES", "ERROR_ACCESS_DENIED", p);
          }
          rt.baseFs.rmdir(p);
        },
      },
    });
    try {
      const lockPath = path.join(rt.rootDir, "winretry.lock");
      const lease = acquireXflockSyncWithOps(
        lockPath,
        { timeoutMs: 2000, pollIntervalMs: 10, fsync: false },
        rt.ops,
      );
      expect(lease.releaseSync()).toBe(true);
      expect(fs.existsSync(lockPath)).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "win-retry-reclaim-monotonicity-and-concurrency": async () => {
    const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
    try {
      // History 1: Transient Windows EACCES during retirement retry while a successor S replaces
      // the lock -> retry re-inspects, returns false, and never evicts successor S.
      const retryLock = path.join(rt.rootDir, "winmono-retry.lock");
      const firstLease = acquireXflockSyncWithOps(
        retryLock,
        { timeoutMs: 0, fsync: false },
        rt.ops,
      );
      const firstOwnerPath = path.join(retryLock, ownerFilename(firstLease.token));
      let successorToken = "";
      let injected = false;
      const retryOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (!injected && src === firstOwnerPath) {
              injected = true;
              // Replace lock on disk with successor S before signaling transient sharing error.
              fs.rmSync(retryLock, { recursive: true, force: true });
              const succ = acquireXflockSyncWithOps(
                retryLock,
                { timeoutMs: 0, fsync: false },
                rt.ops,
              );
              successorToken = succ.token;
              throw makeErrnoError("EACCES", "transient sharing violation", src, 32);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(releaseXflockSyncWithOps(retryLock, { token: firstLease.token }, retryOps)).toBe(
        false,
      );
      expect(injected).toBe(true);
      expect(successorToken).not.toBe("");
      expect(fs.existsSync(path.join(retryLock, ownerFilename(successorToken)))).toBe(true);
      expect(releaseXflockSyncWithOps(retryLock, { token: successorToken }, rt.ops)).toBe(true);

      // History 2: Concurrent async release() calls on the same handle serialize -> strictly 1 true.
      const lockPath = path.join(rt.rootDir, "winmono.lock");
      const lease = await acquireXflockWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
      const [r1, r2, r3] = await Promise.all([lease.release(), lease.release(), lease.release()]);
      expect([r1, r2, r3].filter(Boolean).length).toBe(1);
      expect(lease.released).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "win-path-alias-retirement-excludes-successor": () => {
    // Trailing dot/space and DOS aliases rejected upfront.
    expect(() => validateLockPath("/tmp/app.lock.")).toThrow(RangeError);
    expect(() => validateLockPath("/tmp/app.lock ")).toThrow(RangeError);
    expect(() => validateLockPath("/tmp/CON.lock")).toThrow(RangeError);

    // Token-named retirement against successor S returns false and leaves S untouched.
    const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
    try {
      const lockPath = path.join(rt.rootDir, "alias.lock");
      const oldTok = newLockToken();
      const sLease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
      expect(releaseXflockSyncWithOps(lockPath, { token: oldTok }, rt.ops)).toBe(false);
      expect(fs.existsSync(path.join(lockPath, ownerFilename(sLease.token)))).toBe(true);
      expect(sLease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "win-inspect-transient-permission-error-on-owner-record": () => {
    let fails = 2;
    const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
    try {
      const lockPath = path.join(rt.rootDir, "windp.lock");
      const tok = writeOwnerFile(lockPath, {
        owner: { pidns: null, timens: null, start_ticks: null },
      });
      const ownerPath = path.join(lockPath, ownerFilename(tok));
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p === ownerPath && fails > 0) {
              fails -= 1;
              throw makeErrnoError("EACCES", "STATUS_DELETE_PENDING", p);
            }
            return rt.baseFs.open(p, flags, mode);
          },
        },
      };
      const gen = inspectLockPathGen(ops, lockPath);
      let step = gen.next();
      while (!step.done) {
        step = gen.next();
      }
      expect(step.value.kind).toBe("valid");
      expect(step.value.info?.token).toBe(tok);
      expect(fails).toBe(0);
    } finally {
      rt.cleanup();
    }
  },

  "win-read-regular-file-reparse-and-handle-errors": () => {
    const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
    try {
      const target = path.join(rt.rootDir, "file.json");
      fs.writeFileSync(target, '{"ok":true}');

      // Reparse point -> invalid
      const opsReparse = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat: (p: string) => patchStat(rt.baseFs.lstat(p), { isReparsePoint: true }),
        },
      };
      expect(readRegularFile(opsReparse, target, MAX_OWNER_BYTES)).toEqual({
        status: "invalid",
        data: null,
      });

      // Directory -> invalid
      const dir = path.join(rt.rootDir, "adir");
      fs.mkdirSync(dir);
      expect(readRegularFile(rt.ops, dir, MAX_OWNER_BYTES)).toEqual({
        status: "invalid",
        data: null,
      });

      // Oversized -> oversized
      const big = path.join(rt.rootDir, "big.json");
      fs.writeFileSync(big, Buffer.alloc(128, 0x61));
      expect(readRegularFile(rt.ops, big, 64)).toEqual({ status: "oversized", data: null });

      // Short reads loop until EOF and always close fd
      let closed = 0;
      const opsShort = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          read(fd: number, buf: Uint8Array, offset: number, length: number) {
            return rt.baseFs.read(fd, buf, offset, Math.min(3, length));
          },
          close(fd: number) {
            closed += 1;
            rt.baseFs.close(fd);
          },
        },
      };
      const res = readRegularFile(opsShort, target, MAX_OWNER_BYTES);
      expect(res.status).toBe("ok");
      expect(Buffer.from(res.data!).toString("utf8")).toBe('{"ok":true}');
      expect(closed).toBe(1);
    } finally {
      rt.cleanup();
    }
  },
};
