import fs from "node:fs";
import path from "node:path";

import { expect } from "vitest";

import { type StatInfo, getErrnoCode, makeErrnoError } from "../src/fs.js";
import {
  type XfLock,
  acquireXflockSyncWithOps,
  inspectLockPathGen,
  releaseXflockSyncWithOps,
} from "../src/locking.js";
import { LockTimeoutError, heldDir, newLockToken, ownerFilename } from "../src/protocol.js";
import type { FaultHandler } from "./fault_handlers_core.js";
import { expectRefusedPublishRollsBack } from "./fault_handlers_io.js";
import {
  TEST_SELF_START,
  createFailingPublishRuntime,
  createFaultRuntime,
  entriesOf,
  makeContainer,
  patchStat,
  plantLock,
  thrownBy,
} from "./fault_helpers.js";

export const FAULT_HANDLERS_NETFS: Readonly<Record<string, FaultHandler>> = {
  // ==== nfs_cache (12) ====

  "nfs4-cached-negative-lookup-sleeps": () => {
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "negcache.lock");
      const held = heldDir(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === held) {
              throw makeErrnoError("EEXIST", "held on server", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(
          lockPath,
          { timeoutMs: 100, pollIntervalMs: 20, fsync: false },
          ops,
        ),
      ).toThrow(LockTimeoutError);
      // Slept rather than busy-spinning!
      expect(rt.clock.sleeps.length).toBeGreaterThanOrEqual(4);
    } finally {
      rt.cleanup();
    }
  },

  "lost-nfs3-commit-empty-same-inode-and-retire-errnos": () => {
    // 1. Lost commit reply when same-inode <lock>/held is already empty -> restages cleanly!
    const rt1 = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt1.rootDir, "empty_same.lock");
      const held = heldDir(lockPath);
      let injected = false;
      const ops = {
        ...rt1.ops,
        fs: {
          ...rt1.ops.fs,
          rename(src: string, dst: string) {
            if (!injected && dst === held) {
              injected = true;
              rt1.baseFs.rename(src, dst);
              // Simulate operator retiring owner immediately leaving empty same-inode dir!
              for (const f of fs.readdirSync(held)) {
                fs.unlinkSync(path.join(held, f));
              }
              throw makeErrnoError("ENOENT", "lost reply", src);
            }
            rt1.baseFs.rename(src, dst);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 500, fsync: false }, ops);
      expect(lease.releaseSync()).toBe(true);
    } finally {
      rt1.cleanup();
    }

    // 2. Lost retire reply raising ENOENT, ESTALE, or macOS EINVAL verifies receipt & returns true.
    for (const code of ["ENOENT", "ESTALE", "EINVAL"]) {
      let fired = false;
      const rt = createFaultRuntime({ verifiedLocal: false });
      try {
        const lockPath = path.join(rt.rootDir, `ret_${code}.lock`);
        const tok = plantLock(lockPath);
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            rename(src: string, dst: string) {
              rt.baseFs.rename(src, dst);
              if (!fired && src.includes("owner-")) {
                fired = true;
                throw makeErrnoError(code, `lost retire (${code})`, dst);
              }
            },
          },
        };
        expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
        expect(fs.existsSync(heldDir(lockPath))).toBe(false);

        // 3. The same error after another process released the lock returns false.
        const raced = path.join(rt.rootDir, `race_${code}.lock`);
        const racedHeld = heldDir(raced);
        const racedToken = plantLock(raced);
        const racedOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            rename(src: string, dst: string) {
              if (path.dirname(src) === racedHeld && fs.existsSync(racedHeld)) {
                fs.unlinkSync(src);
                fs.rmdirSync(racedHeld);
                throw makeErrnoError(code, `retire race (${code})`, dst);
              }
              rt.baseFs.rename(src, dst);
            },
          },
        };
        expect(releaseXflockSyncWithOps(raced, { token: racedToken }, racedOps), code).toBe(false);
      } finally {
        rt.cleanup();
      }
    }
  },

  "inspect-stale-readdir-estale-recovery-and-live-raise": () => {
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      // 1. Stale READDIR listing vanished owner on empty held dir recovers to absent even with raiseOnError=true!
      const lockEmpty = path.join(rt.rootDir, "stale_rd_empty.lock");
      const emptyHeld = makeContainer(lockEmpty);
      const fakeOwner = ownerFilename("20261219T143012Z-481920-stale0000001");
      fs.mkdirSync(emptyHeld);
      const opsEmpty = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir(p: string) {
            return p === emptyHeld ? [fakeOwner] : rt.baseFs.readdir(p);
          },
          open(p: string, flags: number, mode?: number) {
            if (p.endsWith(fakeOwner)) {
              throw makeErrnoError("ESTALE", "stale handle", p);
            }
            return rt.ops.fs.open(p, flags, mode);
          },
        },
      };
      const insp = inspectLockPathGen(opsEmpty, lockEmpty, { raiseOnError: true }).next().value;
      expect(insp).toMatchObject({ kind: "absent" });

      // 2. Live non-empty dir with ESTALE on owner propagates ESTALE when raiseOnError=true!
      const lockLive = path.join(rt.rootDir, "stale_rd_live.lock");
      const liveTok = plantLock(lockLive);
      const opsLive = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p === path.join(heldDir(lockLive), ownerFilename(liveTok))) {
              throw makeErrnoError("ESTALE", "live ESTALE", p);
            }
            return rt.ops.fs.open(p, flags, mode);
          },
        },
      };
      expect(() => inspectLockPathGen(opsLive, lockLive, { raiseOnError: true }).next()).toThrow(
        /live ESTALE/,
      );
    } finally {
      rt.cleanup();
    }
  },

  "release-recovers-from-stale-cached-locktmp": () => {
    let refreshed = false;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "stale_lt_rel.lock");
      const held = heldDir(lockPath);
      const tok = plantLock(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lutimes(p: string, a: number, m: number) {
            if (p === lockPath || p === held) {
              refreshed = true;
            }
            rt.baseFs.lutimes(p, a, m);
          },
          rename(src: string, dst: string) {
            if (src.includes("owner-") && !refreshed) {
              throw makeErrnoError("ENOENT", "stale cached container", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      expect(refreshed).toBe(true);
      expect(fs.existsSync(held)).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "acquire-recovers-from-stale-cached-lock-path": () => {
    for (const staleView of ["absent", "empty", "estale"] as const) {
      let refreshed = false;
      const rt = createFaultRuntime({ verifiedLocal: false });
      try {
        const lockPath = path.join(rt.rootDir, `stale_lp_${staleView}.lock`);
        const held = heldDir(lockPath);
        plantLock(lockPath, { owner: { pid: 77777 } }); // dead owner
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            utimes(p: string, a: number, m: number) {
              if (p === lockPath || p === rt.rootDir) {
                refreshed = true;
              }
              rt.baseFs.utimes(p, a, m);
            },
            lstat(p: string) {
              if (p === held && !refreshed) {
                if (staleView === "absent") {
                  throw makeErrnoError("ENOENT", "stale absent", p);
                }
                if (staleView === "estale") {
                  throw makeErrnoError("ESTALE", "stale estale", p);
                }
              }
              return rt.baseFs.lstat(p);
            },
            readdir(p: string) {
              if (p === held && !refreshed && staleView === "empty") {
                return [];
              }
              return rt.baseFs.readdir(p);
            },
          },
        };
        const lease = acquireXflockSyncWithOps(
          lockPath,
          { timeoutMs: 500, pollIntervalMs: 10, reclaimDead: true, fsync: false },
          ops,
        );
        expect(refreshed).toBe(true);
        expect(lease.releaseSync()).toBe(true);
      } finally {
        rt.cleanup();
      }
    }
  },

  "existing-locktmp-looks-absent-until-parent-touched": () => {
    let parentTouched = false;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "touchparent.lock");
      makeContainer(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          utimes(p: string, a: number, m: number) {
            if (p === rt.rootDir) {
              parentTouched = true;
            }
            rt.baseFs.utimes(p, a, m);
          },
          mkdir(p: string, mode: number, recursive?: boolean) {
            if (path.basename(p).startsWith("stage-") && !parentTouched) {
              throw makeErrnoError("ENOENT", "delegation hides container", p);
            }
            rt.baseFs.mkdir(p, mode, recursive);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 500, fsync: false }, ops);
      expect(parentTouched).toBe(true);
      expect(lease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "fuse-mount-refused": () => {
    const rt = createFaultRuntime();
    try {
      const held = acquireXflockSyncWithOps(path.join(rt.rootDir, "held.lock"), {}, rt.ops);
      let mount = rt.rootDir;
      const statfsMagic = (p: string) =>
        p === mount || p.startsWith(mount + path.sep) ? 0x65735546 : null;
      const ops = { ...rt.ops, fs: { ...rt.ops.fs, statfsMagic } };
      const options = { timeoutMs: 0, makeParents: true };
      for (const lockPath of [
        path.join(rt.rootDir, "x.lock"),
        path.join(rt.rootDir, "a/b/x.lock"),
      ]) {
        expect(() => acquireXflockSyncWithOps(lockPath, options, ops)).toThrow(
          expect.objectContaining({
            code: "ENOTSUP",
            path: rt.rootDir,
            message: expect.stringContaining("FUSE mount") as string,
          }),
        );
      }
      expect(entriesOf(rt.rootDir)).toEqual(["held.lock"]);
      // A parent directory that turns out to be on a FUSE mount once it is made is refused too.
      mount = path.join(rt.rootDir, "c");
      expect(() => acquireXflockSyncWithOps(path.join(mount, "x.lock"), options, ops)).toThrow(
        expect.objectContaining({ code: "ENOTSUP", path: mount }),
      );
      expect(entriesOf(rt.rootDir)).toEqual(["c", "held.lock"]);
      expect(entriesOf(mount)).toEqual([]);
      expect(releaseXflockSyncWithOps(held.lockPath, { token: held.token }, ops)).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  // ==== linux_smb (16) ====

  "smb-transient-eio-retried-only-on-smb": () => {
    // 1. On Linux SMB: transient EIO retries and succeeds.
    let smbFails = 2;
    const rtSmb = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rtSmb.rootDir, "smb_eio.lock");
      const tok = plantLock(lockPath);
      const ops = {
        ...rtSmb.ops,
        fs: {
          ...rtSmb.ops.fs,
          rename(src: string, dst: string) {
            if (src.includes("owner-") && smbFails > 0) {
              smbFails -= 1;
              throw makeErrnoError("EIO", "SMB sharing violation", dst);
            }
            rtSmb.baseFs.rename(src, dst);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      expect(smbFails).toBe(0);
    } finally {
      rtSmb.cleanup();
    }

    // 2. On local ext4: EIO propagates immediately (0 retries).
    const rtLocal = createFaultRuntime({ linuxSmb: false, verifiedLocal: true });
    try {
      const lockPath = path.join(rtLocal.rootDir, "local_eio.lock");
      const tok = plantLock(lockPath);
      const ops = {
        ...rtLocal.ops,
        fs: {
          ...rtLocal.ops.fs,
          rename(src: string, dst: string) {
            if (src.includes("owner-")) {
              throw makeErrnoError("EIO", "real disk EIO", dst);
            }
            rtLocal.baseFs.rename(src, dst);
          },
        },
      };
      try {
        releaseXflockSyncWithOps(lockPath, { token: tok }, ops);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("EIO");
      }
      expect(rtLocal.clock.sleeps.length).toBe(0);
    } finally {
      rtLocal.cleanup();
    }
  },

  "smb-synthetic-inode-and-enotdir": () => {
    let enotdirOnce = true;
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_enotdir.lock");
      const held = heldDir(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === held && enotdirOnce) {
              enotdirOnce = false;
              throw makeErrnoError("ENOTDIR", "cifs_rename2 transient ENOTDIR", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(
        lockPath,
        { timeoutMs: 5000, pollIntervalMs: 10, fsync: false },
        ops,
      );
      expect(enotdirOnce).toBe(false);
      expect(lease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "smb-transient-non-dir-lstat-rechecked": () => {
    let fakeNonDir = true;
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_nondir.lock");
      const held = heldDir(lockPath);
      plantLock(lockPath, { owner: { pid: 4242, start: TEST_SELF_START } });
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === held) {
              throw makeErrnoError("ENOTDIR", "SMB ENOTDIR", dst);
            }
            rt.baseFs.rename(src, dst);
          },
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            if (p === held && fakeNonDir) {
              fakeNonDir = false;
              return patchStat(st, { isDirectory: false, isFile: true });
            }
            return st;
          },
        },
      };
      // Rechecks non-dir lstat, sees real dir, and times out cleanly instead of ENOTDIR!
      expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops)).toThrow(
        LockTimeoutError,
      );
      expect(fakeNonDir).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "smb-cached-non-dir-acquire": () => {
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      // 1. Short timeout expires before 2s SMB non-dir cache window -> LockTimeoutError (unknown), NOT ENOTDIR!
      const lock1 = path.join(rt.rootDir, "smb_cached_short.lock");
      fs.writeFileSync(lock1, "cached-wrong");
      try {
        acquireXflockSyncWithOps(
          lock1,
          { timeoutMs: 100, pollIntervalMs: 10, fsync: false },
          rt.ops,
        );
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("unknown");
      }

      // 2. Timeout > 2s outlasts SMB non-dir cache window on a real regular file -> raises ENOTDIR!
      const lock2 = path.join(rt.rootDir, "smb_real_file.lock");
      fs.writeFileSync(lock2, "real-file");
      try {
        acquireXflockSyncWithOps(
          lock2,
          { timeoutMs: 5000, pollIntervalMs: 10, fsync: false },
          rt.ops,
        );
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("ENOTDIR");
      }
    } finally {
      rt.cleanup();
    }
  },

  "smb-cached-non-dir-locktmp": () => {
    let wrongAnswers = 100;
    const rt = createFaultRuntime({
      linuxSmb: true,
      fsOverrides: (baseFs) => ({
        lstat(p: string): StatInfo {
          const st = baseFs.lstat(p);
          const isWrong = path.basename(p) === "x.lock" && wrongAnswers-- > 0;
          return isWrong ? patchStat(st, { isDirectory: false, isFile: true }) : st;
        },
      }),
    });
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      makeContainer(lockPath);
      const slept = (): number => rt.clock.sleeps.reduce((sum, ms) => sum + ms, 0);
      const acquire = (timeoutMs: number): XfLock =>
        acquireXflockSyncWithOps(lockPath, { timeoutMs, fsync: false }, rt.ops);
      const held = acquire(5000);
      expect(slept()).toBeGreaterThan(2000);
      wrongAnswers = 20;
      expect(held.releaseSync()).toBe(true);
      expect(slept()).toBeGreaterThan(2800);

      wrongAnswers = Infinity;
      for (const timeoutMs of [0, 500]) {
        const err = thrownBy(() => acquire(timeoutMs));
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as Error).message).toContain("SMB mount can say so wrongly");
      }
      expect(getErrnoCode(thrownBy(() => acquire(5000)))).toBe("ENOTDIR");
    } finally {
      rt.cleanup();
    }
  },

  "smb-acquire-waits-out-refused-publish": () => {
    const { rt, lockPath, state } = createFailingPublishRuntime("EACCES", 60, false, {
      linuxSmb: true,
    });
    try {
      const options = { timeoutMs: 200_000, pollIntervalMs: 1000 };
      const lease = acquireXflockSyncWithOps(lockPath, options, rt.ops);
      expect(state.left).toBe(0);
      expect(rt.clock.sleeps.length).toBeGreaterThan(50);
      expect(lease.releaseSync()).toBe(true);

      state.left = Infinity;
      const err = thrownBy(() => acquireXflockSyncWithOps(lockPath, options, rt.ops));
      expect(err).toBeInstanceOf(LockTimeoutError);
      expect((err as Error).message).toContain("publish refused with EACCES");
      expect(entriesOf(rt.rootDir)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "smb-leaked-handle-eio-release": () => {
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_leak.lock");
      const tok = plantLock(lockPath);
      const startMono = rt.clock.monotonicMs();
      let directUnlinks = 0;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          unlink(p: string) {
            if (p.startsWith(lockPath) && p.includes("owner-")) {
              directUnlinks += 1;
            }
            rt.baseFs.unlink(p);
          },
          rename(src: string, dst: string) {
            // Block retire rename for 35 virtual seconds (simulating Samba leaked handle timeout)!
            if (src.includes("owner-") && rt.clock.monotonicMs() - startMono < 35_000) {
              throw makeErrnoError("EIO", "leaked SMB handle blocks rename", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      // MUST NOT have fallen back to in-place unlink on Linux SMB EIO!
      expect(directUnlinks).toBe(0);
      expect(rt.clock.monotonicMs() - startMono).toBeGreaterThanOrEqual(35_000);
    } finally {
      rt.cleanup();
    }
  },

  "smb-held-lock-is-never-listed-or-opened": () => {
    // `createFaultRuntime()` fails the test when anything lists `<lock>` or opens `<lock>/held`.
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const [dead, live] = [{ pid: 77777 }, { pid: 4242, start: TEST_SELF_START }];
      for (const owner of [dead, live]) {
        const token = plantLock(lockPath, { owner });
        for (const timeoutMs of [0, 30_000]) {
          const err = thrownBy(() => acquireXflockSyncWithOps(lockPath, { timeoutMs }, rt.ops));
          expect(err).toBeInstanceOf(LockTimeoutError);
          expect((err as LockTimeoutError).holderState).toBe("contended");
          expect((err as LockTimeoutError).holderToken).toBeNull();
          expect((err as LockTimeoutError).message).toContain("does not look for the holder");
        }
        expect(releaseXflockSyncWithOps(lockPath, { token: newLockToken() }, rt.ops)).toBe(false);
        expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
        expect(entriesOf(rt.rootDir)).toEqual([]);
      }
    } finally {
      rt.cleanup();
    }
  },

  "smb-mount-that-fails-statfs-is-not-looked-into": () => {
    let calls = 0;
    let failsAt = 0;
    // `createFaultRuntime()` fails the test when anything looks into the lock.
    const rt = createFaultRuntime({
      linuxSmb: true,
      fsOverrides: (inner) => ({
        statfsMagic(p) {
          calls += 1;
          // One check asks for the parent, then for `<lock>` itself.
          return calls === failsAt || calls === failsAt + 1 ? null : inner.statfsMagic(p);
        },
      }),
    });
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const held = heldDir(lockPath);
      const token = plantLock(lockPath, { owner: { pid: 77777 } });
      for (failsAt = 1; ; failsAt += 1) {
        calls = 0;
        const options = { timeoutMs: 500 };
        const err = thrownBy(() => acquireXflockSyncWithOps(lockPath, options, rt.ops));
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("contended");
        expect((err as LockTimeoutError).holderToken).toBeNull();
        if (failsAt > calls) {
          break;
        }
      }
      failsAt = 0;
      expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
      // A release does not list a lock that a foreign entry keeps.
      for (failsAt = 1; ; failsAt += 1) {
        const tok2 = plantLock(lockPath);
        fs.mkdirSync(path.join(held, "junk"));
        calls = 0;
        expect(releaseXflockSyncWithOps(lockPath, { token: tok2 }, rt.ops)).toBe(true);
        expect(fs.readdirSync(held)).toEqual(["junk"]);
        fs.rmSync(held, { recursive: true });
        if (failsAt > calls) {
          break;
        }
      }
      expect(entriesOf(rt.rootDir)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "smb-release-raises-an-lstat-error-of-its-record": () => {
    let failing = "";
    // `createFaultRuntime()` fails the test when anything looks into the lock.
    const rt = createFaultRuntime({
      linuxSmb: true,
      fsOverrides: (inner) => ({
        lstat(p) {
          if (path.basename(p) === failing) {
            throw makeErrnoError("EIO", "i/o error", p);
          }
          return inner.lstat(p);
        },
      }),
    });
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, rt.ops);
      failing = ownerFilename(lease.token);
      const release = () => releaseXflockSyncWithOps(lockPath, { token: lease.token }, rt.ops);
      expect(getErrnoCode(thrownBy(release))).toBe("EIO");
      failing = "";
      expect(lease.releaseSync()).toBe(true);
      expect(entriesOf(rt.rootDir)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "smb-release-counts-only-a-regular-record": () => {
    // `createFaultRuntime()` fails the test when anything looks into the lock.
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const held = makeContainer(lockPath);
      const token = newLockToken();
      fs.mkdirSync(path.join(held, ownerFilename(token)), { recursive: true });
      expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(false);
      expect(fs.readdirSync(held)).toEqual([ownerFilename(token)]);
    } finally {
      rt.cleanup();
    }
  },

  "smb-lost-release-settled-by-names": () => {
    for (const there of ["nothing", "successor", "cached record"]) {
      const cached = new Map<string, StatInfo>();
      const rt = createFaultRuntime({
        linuxSmb: true,
        fsOverrides: (inner) => ({ lstat: (p) => cached.get(p) ?? inner.lstat(p) }),
      });
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        const held = heldDir(lockPath);
        const token = plantLock(lockPath);
        if (there === "cached record") {
          // For a second, another mount still shows it. Each change to it fails.
          for (const p of [held, path.join(held, ownerFilename(token))]) {
            cached.set(p, rt.baseFs.lstat(p));
          }
        }
        fs.rmSync(held, { recursive: true });
        const successor = there === "successor" ? plantLock(lockPath) : null;
        expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(false);
        expect(rt.clock.sleeps.reduce((a, b) => a + b, 0)).toBeLessThan(500);
        if (successor !== null) {
          expect(releaseXflockSyncWithOps(lockPath, { token: successor }, rt.ops)).toBe(true);
        }
        expect(entriesOf(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }
    }
  },

  "smb-release-survives-missing-errors-between-refusals": () => {
    let step = 0;
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_interleave.lock");
      const tok = plantLock(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (src.includes("owner-")) {
              step += 1;
              if (step === 1) {
                throw makeErrnoError("EIO", "SMB refusal #1", dst);
              }
              if (step === 2) {
                throw makeErrnoError("ENOENT", "spurious ENOENT between refusals", dst);
              }
              if (step === 3) {
                throw makeErrnoError("EIO", "SMB refusal #2", dst);
              }
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      expect(step).toBe(4);
    } finally {
      rt.cleanup();
    }
  },

  "smb-failed-acquire-cleanup-shares-single-limit": () => {
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_single_budget.lock");
      const held = heldDir(lockPath);
      const startMono = rt.clock.monotonicMs();
      let interrupted = false;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lutimes(p: string, a: number, m: number) {
            // One interrupt, right after the commit. The rollback touches `<lock>/held` again.
            if (p === held && !interrupted) {
              interrupted = true;
              throw new Error("PostCommitInterrupt");
            }
            rt.baseFs.lutimes(p, a, m);
          },
          rename(src: string, dst: string) {
            if (src.includes("owner-")) {
              throw makeErrnoError("EIO", "persistent SMB rollback EIO", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops)).toThrow(
        /PostCommitInterrupt/,
      );
      const elapsed = rt.clock.monotonicMs() - startMono;
      // Shared single 60s budget across all 3 outer rollback attempts (NOT 3 * 60s = 180s!).
      expect(elapsed).toBeGreaterThanOrEqual(60_000);
      expect(elapsed).toBeLessThan(70_000);
    } finally {
      rt.cleanup();
    }
  },

  "smb-release-rechecks-transient-non-dir-lstat": () => {
    let fakeOnce = true;
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_rel_nondir.lock");
      const held = heldDir(lockPath);
      const tok = plantLock(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            if (p === held && fakeOnce) {
              fakeOnce = false;
              return patchStat(st, { isDirectory: false, isFile: true });
            }
            return st;
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      expect(fakeOnce).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "smb-applied-publish-settled-by-names": async () => {
    for (const code of ["EIO", "ENOTDIR"]) {
      for (const ending of ["timeout", "sync abort", "async abort"] as const) {
        await expectRefusedPublishRollsBack(code, ending, { linuxSmb: true });
      }
      const { rt, lockPath } = createFailingPublishRuntime(code, 1, true, {
        linuxSmb: true,
      });
      try {
        const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 5000 }, rt.ops);
        expect(lease.releaseSync()).toBe(true);
        expect(entriesOf(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }
    }
    // After ENOENT, `<lock>/held` also looks absent at first, so acquire stages again, or it looks
    // at `<lock>/held` for the last time. It then finds its first record by its name.
    for (const timeoutMs of [0, 5000]) {
      let published = false;
      let hidden = 0;
      const rt = createFaultRuntime({
        linuxSmb: true,
        fsOverrides: (inner) => ({
          rename(src, dst) {
            inner.rename(src, dst);
            if (
              path.basename(dst) === "held" &&
              path.basename(path.dirname(dst)) === "x.lock" &&
              !published
            ) {
              published = true;
              throw makeErrnoError("ENOENT", "rename ran and reported an error", dst);
            }
          },
          lstat(p) {
            if (
              published &&
              hidden < 2 &&
              path.basename(p) === "held" &&
              path.basename(path.dirname(p)) === "x.lock"
            ) {
              hidden += 1;
              throw makeErrnoError("ENOENT", "a wrong answer from a cache", p);
            }
            return inner.lstat(p);
          },
        }),
      });
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs }, rt.ops);
        expect(lease.releaseSync()).toBe(true);
        expect(hidden).toBe(2);
        expect(entriesOf(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }
    }
  },

  "sticky-parent-foreign-owner-refused": () => {
    const rt = createFaultRuntime({
      platform: "linux",
      fsOverrides: (inner) => ({
        getEuid: () => 1000,
        stat(p) {
          const st = inner.stat(p);
          if (p === rt.rootDir) {
            return { ...st, mode: 0o41777, uid: 0 };
          }
          return st;
        },
        lstat(p) {
          const st = inner.lstat(p);
          if (path.basename(p) === "sticky.lock") {
            return { ...st, uid: 2000 };
          }
          return st;
        },
      }),
    });
    try {
      const lockPath = path.join(rt.rootDir, "sticky.lock");
      fs.mkdirSync(lockPath);
      fs.writeFileSync(path.join(lockPath, ".xflock-f02"), "");
      const err = thrownBy(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, rt.ops));
      expect((err as NodeJS.ErrnoException).code).toBe("EACCES");
      expect((err as Error).message).toContain("sticky world-writable");
      expect((err as Error).message).not.toContain("umask 002");
    } finally {
      rt.cleanup();
    }
  },
};
