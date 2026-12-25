import fs from "node:fs";
import path from "node:path";

import { expect } from "vitest";

import { getErrnoCode, makeErrnoError } from "../src/fs.js";
import {
  acquireXflockSyncWithOps,
  inspectLockPathGen,
  releaseXflockSyncWithOps,
} from "../src/locking.js";
import { LockTimeoutError, locktmpDir, ownerFilename } from "../src/protocol.js";
import type { FaultHandler } from "./fault_handlers_core.js";
import { expectRefusedPublishRollsBack } from "./fault_handlers_io.js";
import { TEST_SELF_START, createFaultRuntime, patchStat, writeOwnerFile } from "./fault_helpers.js";

export const FAULT_HANDLERS_NETFS: Readonly<Record<string, FaultHandler>> = {
  // ==== nfs_cache (12) ====

  "lost-nfs3-commit-rename-with-inspect-estale-eio": () => {
    for (const code of ["ESTALE", "EIO"]) {
      let renameDone = false;
      let inspectFailed = false;
      const rt = createFaultRuntime({ verifiedLocal: false });
      try {
        const lockPath = path.join(rt.rootDir, `lost_${code}.lock`);
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            rename(src: string, dst: string) {
              if (!renameDone && dst === lockPath) {
                renameDone = true;
                rt.baseFs.rename(src, dst);
                throw makeErrnoError("ENOENT", "lost NFSv3 RENAME reply", src);
              }
              rt.baseFs.rename(src, dst);
            },
            open(p: string, flags: number, mode?: number) {
              if (renameDone && !inspectFailed && p.startsWith(lockPath) && p.includes("owner-")) {
                inspectFailed = true;
                throw makeErrnoError(code, `transient ${code}`, p);
              }
              return rt.ops.fs.open(p, flags, mode);
            },
          },
        };
        try {
          const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
          expect(lease.releaseSync()).toBe(true);
        } catch {
          // If EIO raised out of inspect, rollback MUST have retired the committed orphan!
        }
        expect(fs.existsSync(lockPath)).toBe(false);
      } finally {
        rt.cleanup();
      }
    }
  },

  "lost-rename-owner-read-estale-eio-reconciles": () => {
    for (const faultCode of ["ESTALE", "EIO"] as const) {
      for (const faultPoint of ["open", "read"] as const) {
        const rt = createFaultRuntime({ verifiedLocal: false });
        try {
          const lockPath = path.join(rt.rootDir, `read_${faultCode}_${faultPoint}.lock`);
          let renameDone = false;
          let faultInjected = false;
          let targetRecFd: number | null = null;
          const ops = {
            ...rt.ops,
            fs: {
              ...rt.ops.fs,
              rename(src: string, dst: string) {
                if (!renameDone && dst === lockPath) {
                  renameDone = true;
                  rt.baseFs.rename(src, dst);
                  throw makeErrnoError("ENOENT", "lost NFSv3 RENAME reply", src);
                }
                rt.baseFs.rename(src, dst);
              },
              open(p: string, flags: number, mode?: number) {
                if (
                  renameDone &&
                  !faultInjected &&
                  p.includes("owner-") &&
                  p.startsWith(lockPath)
                ) {
                  if (faultPoint === "open") {
                    faultInjected = true;
                    throw makeErrnoError(faultCode, `simulated ${faultCode} on open`, p);
                  }
                  const fd = rt.ops.fs.open(p, flags, mode);
                  targetRecFd = fd;
                  return fd;
                }
                return rt.ops.fs.open(p, flags, mode);
              },
              read(fd: number, buf: Uint8Array, offset: number, length: number) {
                if (faultPoint === "read" && renameDone && !faultInjected && targetRecFd === fd) {
                  faultInjected = true;
                  targetRecFd = null;
                  throw makeErrnoError(faultCode, `simulated ${faultCode} on read`);
                }
                return rt.ops.fs.read(fd, buf, offset, length);
              },
            },
          };
          try {
            acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
            expect.unreachable();
          } catch (err) {
            expect(getErrnoCode(err)).toBe(faultCode);
          }
          expect(renameDone).toBe(true);
          expect(faultInjected).toBe(true);
          // Outer rollback reconciled and retired our committed orphan lock!
          expect(fs.existsSync(lockPath)).toBe(false);
          const retry = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
          expect(retry.releaseSync()).toBe(true);
        } finally {
          rt.cleanup();
        }
      }
    }
  },

  "nfs4-cached-negative-lookup-sleeps": () => {
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "negcache.lock");
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === lockPath) {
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
    // 1. Lost commit reply when same-inode <lock> is already empty -> restages cleanly!
    const rt1 = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt1.rootDir, "empty_same.lock");
      let injected = false;
      const ops = {
        ...rt1.ops,
        fs: {
          ...rt1.ops.fs,
          rename(src: string, dst: string) {
            if (!injected && dst === lockPath) {
              injected = true;
              rt1.baseFs.rename(src, dst);
              // Simulate operator retiring owner immediately leaving empty same-inode dir!
              for (const f of fs.readdirSync(lockPath)) {
                fs.unlinkSync(path.join(lockPath, f));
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
        const tok = writeOwnerFile(lockPath);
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
        expect(fs.existsSync(lockPath)).toBe(false);
      } finally {
        rt.cleanup();
      }
    }
  },

  "estale-locktmp-lstat-retry": () => {
    let staleOnce = true;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "estale_lt.lock");
      const lt = locktmpDir(lockPath);
      fs.mkdirSync(lt, { recursive: true });
      const tok = writeOwnerFile(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            if (p === lt && staleOnce) {
              staleOnce = false;
              throw makeErrnoError("ESTALE", "stale .locktmp dentry", p);
            }
            return rt.baseFs.lstat(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      expect(staleOnce).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "inspect-stale-readdir-estale-recovery-and-live-raise": () => {
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      // 1. Stale READDIR listing vanished owner on empty dir recovers to absent even with raiseOnError=true!
      const lockEmpty = path.join(rt.rootDir, "stale_rd_empty.lock");
      const fakeOwner = ownerFilename("20261219T143012Z-481920-stale0000001");
      fs.mkdirSync(lockEmpty);
      const opsEmpty = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir(p: string) {
            return p === lockEmpty ? [fakeOwner] : rt.baseFs.readdir(p);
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
      const liveTok = writeOwnerFile(lockLive);
      const opsLive = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p === path.join(lockLive, ownerFilename(liveTok))) {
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

  "nfs-negative-dentry-revalidation-ensure-locktmp": () => {
    let revalidated = false;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "negdentry.lock");
      const lt = locktmpDir(lockPath);
      fs.mkdirSync(lt, { recursive: true });
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir(p: string) {
            if (p === rt.rootDir) {
              revalidated = true;
            }
            return rt.baseFs.readdir(p);
          },
          lstat(p: string) {
            if (p === lt && !revalidated) {
              throw makeErrnoError("ENOENT", "stale negative dentry", p);
            }
            return rt.baseFs.lstat(p);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 500, fsync: false }, ops);
      expect(revalidated).toBe(true);
      expect(lease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "estale-locktmp-dentry": () => {
    // 1. Acquire purges stale positive .locktmp dentry via rmdir and recovers.
    const rt1 = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt1.rootDir, "estale_acq.lock");
      const lt = locktmpDir(lockPath);
      fs.mkdirSync(lt, { recursive: true });
      let purged = false;
      const ops = {
        ...rt1.ops,
        fs: {
          ...rt1.ops.fs,
          rmdir(p: string) {
            if (p === lt) {
              purged = true;
            }
            rt1.baseFs.rmdir(p);
          },
          lstat(p: string) {
            if (p === lt && !purged) {
              throw makeErrnoError("ESTALE", "stale positive dentry", p);
            }
            return rt1.baseFs.lstat(p);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 500, fsync: false }, ops);
      expect(purged).toBe(true);
      expect(lease.releaseSync()).toBe(true);
    } finally {
      rt1.cleanup();
    }

    // 2. Persistent ESTALE on .locktmp during release falls back to token-safe direct unlink!
    const rt2 = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt2.rootDir, "estale_rel.lock");
      const tok = writeOwnerFile(lockPath);
      const lt = locktmpDir(lockPath);
      const ops = {
        ...rt2.ops,
        fs: {
          ...rt2.ops.fs,
          mkdir(p: string) {
            if (p === lt) {
              throw makeErrnoError("ESTALE", "persistent ESTALE", p);
            }
            rt2.baseFs.mkdir(p, 0o775);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      expect(fs.existsSync(lockPath)).toBe(false);
    } finally {
      rt2.cleanup();
    }
  },

  "acquire-recovers-from-stale-cached-locktmp": () => {
    let refreshed = false;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "stale_lt_acq.lock");
      const lt = locktmpDir(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          utimes(p: string, a: number, m: number) {
            if (p === rt.rootDir) {
              refreshed = true;
            }
            rt.baseFs.utimes(p, a, m);
          },
          mkdir(p: string, mode: number, recursive?: boolean) {
            if (path.basename(p).startsWith("stage-") && !refreshed) {
              throw makeErrnoError("ENOENT", "stale cached .locktmp", p);
            }
            rt.baseFs.mkdir(p, mode, recursive);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 500, fsync: false }, ops);
      expect(refreshed).toBe(true);
      expect(lease.releaseSync()).toBe(true);
      expect(fs.existsSync(lt)).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "release-recovers-from-stale-cached-locktmp": () => {
    let refreshed = false;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "stale_lt_rel.lock");
      const tok = writeOwnerFile(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lutimes(p: string, a: number, m: number) {
            if (p === lockPath || p === locktmpDir(lockPath)) {
              refreshed = true;
            }
            rt.baseFs.lutimes(p, a, m);
          },
          rename(src: string, dst: string) {
            if (src.includes("owner-") && !refreshed) {
              throw makeErrnoError("ENOENT", "stale cached .locktmp", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      expect(refreshed).toBe(true);
      expect(fs.existsSync(lockPath)).toBe(false);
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
        writeOwnerFile(lockPath, { owner: { pid: 77777 } }); // dead owner
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            utimes(p: string, a: number, m: number) {
              if (p === rt.rootDir) {
                refreshed = true;
              }
              rt.baseFs.utimes(p, a, m);
            },
            lstat(p: string) {
              if (p === lockPath && !refreshed) {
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
              if (p === lockPath && !refreshed && staleView === "empty") {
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
      const lt = locktmpDir(lockPath);
      fs.mkdirSync(lt, { recursive: true });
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
          lstat(p: string) {
            if (p === lt && !parentTouched) {
              throw makeErrnoError("ENOENT", "delegation hides .locktmp", p);
            }
            return rt.baseFs.lstat(p);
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
      const statfsMagic = (p: string) => (p === rt.rootDir ? 0x65735546 : null);
      const ops = { ...rt.ops, fs: { ...rt.ops.fs, statfsMagic } };
      expect(() =>
        acquireXflockSyncWithOps(path.join(rt.rootDir, "x.lock"), { timeoutMs: 0 }, ops),
      ).toThrow(
        expect.objectContaining({
          code: "ENOTSUP",
          path: rt.rootDir,
          message: expect.stringContaining("FUSE mount") as string,
        }),
      );
      expect(fs.readdirSync(rt.rootDir)).toEqual(["held.lock"]);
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
      const tok = writeOwnerFile(lockPath);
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
      const tok = writeOwnerFile(lockPath);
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

  "smb-synthetic-inode-silly-rename-and-enotdir": () => {
    let inoTick = 1000n;
    let enotdirOnce = true;
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_silly.lock");
      const tok = writeOwnerFile(lockPath, { owner: { pid: 77777 } });
      // Plant ephemeral Linux SMB `.__smb*` silly-rename placeholder alongside owner!
      fs.writeFileSync(path.join(lockPath, ".__smb00001"), "ephemeral");

      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            if (p === lockPath) {
              inoTick += 1n;
              return patchStat(st, { ino: inoTick }); // noserverino shifting inode
            }
            return st;
          },
          rename(src: string, dst: string) {
            if (dst === lockPath && enotdirOnce) {
              enotdirOnce = false;
              throw makeErrnoError("ENOTDIR", "cifs_rename2 transient ENOTDIR", dst);
            }
            rt.baseFs.rename(src, dst);
          },
          rmdir(p: string) {
            if (p === lockPath) {
              // Remove ephemeral .__smb placeholder as reader closes handle.
              const silly = path.join(lockPath, ".__smb00001");
              if (fs.existsSync(silly)) {
                fs.unlinkSync(silly);
              }
            }
            rt.baseFs.rmdir(p);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(
        lockPath,
        { timeoutMs: 500, pollIntervalMs: 10, reclaimDead: true, fsync: false },
        ops,
      );
      expect(lease.token).not.toBe(tok);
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
      writeOwnerFile(lockPath, { owner: { pid: 4242, start: TEST_SELF_START } });
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === lockPath) {
              throw makeErrnoError("ENOTDIR", "SMB ENOTDIR", dst);
            }
            rt.baseFs.rename(src, dst);
          },
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            if (p === lockPath && fakeNonDir) {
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

  "smb-acquire-waits-out-refused-publish": () => {
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      // 1. Transient EACCES within 2s SMB grace window succeeds!
      const lock1 = path.join(rt.rootDir, "smb_pub1.lock");
      let refuses = 3;
      const opsTransient = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === lock1 && refuses > 0) {
              refuses -= 1;
              throw makeErrnoError("EACCES", "Samba transient publish refusal", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(
        lock1,
        { timeoutMs: 3000, pollIntervalMs: 100, fsync: false },
        opsTransient,
      );
      expect(refuses).toBe(0);
      expect(lease.releaseSync()).toBe(true);

      // 2. Lasting EACCES beyond 2s grace window raises EACCES!
      const lock2 = path.join(rt.rootDir, "smb_pub2.lock");
      const opsLasting = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === lock2) {
              throw makeErrnoError("EACCES", "lasting refusal", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(
          lock2,
          { timeoutMs: 5000, pollIntervalMs: 500, fsync: false },
          opsLasting,
        );
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("EACCES");
      }
    } finally {
      rt.cleanup();
    }
  },

  "smb-leaked-handle-eio-release": () => {
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_leak.lock");
      const tok = writeOwnerFile(lockPath);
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

  "smb-waiter-deferred-single-record-read": () => {
    let openCount = 0;
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_defer.lock");
      const tok = writeOwnerFile(lockPath, {
        owner: { pid: 4242, start: TEST_SELF_START },
      });
      const ownerPath = path.join(lockPath, ownerFilename(tok));
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p === ownerPath) {
              openCount += 1;
            }
            return rt.ops.fs.open(p, flags, mode);
          },
        },
      };
      // Wait 3.5s polling every 200ms -> defers read for 2s, then opens owner record ONLY ONCE!
      expect(() =>
        acquireXflockSyncWithOps(
          lockPath,
          { timeoutMs: 3500, pollIntervalMs: 200, fsync: false },
          ops,
        ),
      ).toThrow(LockTimeoutError);
      expect(openCount).toBe(1);
    } finally {
      rt.cleanup();
    }
  },

  "smb-short-timeout-reclaims-dead-immediately": () => {
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_short.lock");
      writeOwnerFile(lockPath, { owner: { pid: 77777 } });
      const startMono = rt.clock.monotonicMs();
      // Timeout < 2s does NOT defer read -> dead lock reclaimed immediately!
      const lease = acquireXflockSyncWithOps(
        lockPath,
        { timeoutMs: 500, pollIntervalMs: 50, reclaimDead: true, fsync: false },
        rt.ops,
      );
      expect(rt.clock.monotonicMs() - startMono).toBeLessThan(200);
      expect(lease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "smb-read-delay-ends-at-deadline": () => {
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_dl.lock");
      const tok = writeOwnerFile(lockPath, {
        owner: { pid: 4242, start: TEST_SELF_START },
      });
      // Timeout = 2100ms, poll = 500ms -> even when holder is seen near deadline, record is read for diagnostics.
      try {
        acquireXflockSyncWithOps(
          lockPath,
          { timeoutMs: 2100, pollIntervalMs: 500, fsync: false },
          rt.ops,
        );
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("running");
        expect(te.holderToken).toBe(tok);
      }
    } finally {
      rt.cleanup();
    }
  },

  "smb-release-survives-missing-errors-between-refusals": () => {
    let step = 0;
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_interleave.lock");
      const tok = writeOwnerFile(lockPath);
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

  "smb-phantom-locktmp-replaced": () => {
    let replaced = false;
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_phantom.lock");
      const lt = locktmpDir(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          mkdir(p: string, mode: number, recursive?: boolean) {
            if (path.basename(p).startsWith("stage-") && !replaced) {
              throw makeErrnoError("ENOENT", "phantom .locktmp", p);
            }
            rt.baseFs.mkdir(p, mode, recursive);
          },
          lutimes(p: string, a: number, m: number) {
            if (p === lt && !replaced) {
              throw makeErrnoError("ENOENT", "phantom disappears on touch", p);
            }
            rt.baseFs.lutimes(p, a, m);
          },
          rename(src: string, dst: string) {
            if (dst === lt && path.basename(src).startsWith(".locktmp-")) {
              replaced = true;
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 2000, fsync: false }, ops);
      expect(replaced).toBe(true);
      expect(lease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "smb-repeated-try-locks-read-once": () => {
    let openCount = 0;
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_trylock.lock");
      const tok = writeOwnerFile(lockPath, {
        owner: { pid: 4242, start: TEST_SELF_START },
      });
      const ownerPath = path.join(lockPath, ownerFilename(tok));
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p === ownerPath) {
              openCount += 1;
            }
            return rt.ops.fs.open(p, flags, mode);
          },
        },
      };
      for (let i = 0; i < 5; i += 1) {
        expect(() =>
          acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops),
        ).toThrow(LockTimeoutError);
      }
      expect(openCount).toBe(1);
    } finally {
      rt.cleanup();
    }
  },

  "smb-refused-reclaim-does-not-reopen-record": () => {
    let openCount = 0;
    let eioFails = 3;
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_reclaim_once.lock");
      const tok = writeOwnerFile(lockPath, { owner: { pid: 77777 } });
      const ownerPath = path.join(lockPath, ownerFilename(tok));
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p === ownerPath) {
              openCount += 1;
            }
            return rt.ops.fs.open(p, flags, mode);
          },
          rename(src: string, dst: string) {
            if (src === ownerPath && eioFails > 0) {
              eioFails -= 1;
              throw makeErrnoError("EIO", "transient SMB EIO on reclaim", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(
        lockPath,
        { timeoutMs: 1000, pollIntervalMs: 10, reclaimDead: true, fsync: false },
        ops,
      );
      expect(eioFails).toBe(0);
      expect(openCount).toBe(1);
      expect(lease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "smb-failed-acquire-cleanup-shares-single-limit": () => {
    const rt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rt.rootDir, "smb_single_budget.lock");
      const startMono = rt.clock.monotonicMs();
      let interrupted = false;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lutimes(p: string, a: number, m: number) {
            // One interrupt, right after the commit. The rollback touches `<lock>` again.
            if (p === lockPath && !interrupted) {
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
      const tok = writeOwnerFile(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            if (p === lockPath && fakeOnce) {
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

  "smb-applied-publish-eio-rolls-back": async () => {
    for (const code of ["EIO", "ENOTDIR"]) {
      for (const ending of ["timeout", "sync abort", "async abort"] as const) {
        await expectRefusedPublishRollsBack(code, ending, { linuxSmb: true });
      }
    }
  },
};
