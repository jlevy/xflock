import fs from "node:fs";
import path from "node:path";

import { expect } from "vitest";

import {
  type FsOps,
  type RuntimeOps,
  type StatInfo,
  getErrnoCode,
  makeErrnoError,
  throwIfAborted,
} from "../src/fs.js";
import {
  type XfLock,
  acquireXflockSyncWithOps,
  acquireXflockWithOps,
  inspectLockPathGen,
  releaseXflockSyncWithOps,
  runSync,
  withXflockSyncWithOps,
} from "../src/locking.js";
import {
  LockLostError,
  LockTimeoutError,
  OWNER_FILE_RE,
  newLockToken,
  ownerFilename,
} from "../src/protocol.js";
import type { FaultHandler } from "./fault_handlers_core.js";
import {
  type FaultRuntime,
  type FaultRuntimeConfig,
  TEST_SELF_START,
  createFailingPublishRuntime,
  createFaultRuntime,
  patchStat,
  writeOwnerFile,
  entriesOf,
  thrownBy,
  heldOf,
  isHeldOf,
} from "./fault_helpers.js";

const STAGE_NAME = /^stage-/;
const OWNER_NAME = /^owner-/;

const EACH_PLATFORM: readonly FaultRuntimeConfig[] = [
  { platform: "linux" },
  { platform: "darwin", pidns: null, timens: null },
  { platform: "win32", pidns: null, timens: null },
];

/** Perform each `rename` of an entry with a matching name, then report `EINTR`. */
function applyThenInterrupt(name: RegExp, errors: string[]): (inner: FsOps) => Partial<FsOps> {
  return (inner) => ({
    rename(src, dst) {
      if (!name.test(path.basename(src))) {
        inner.rename(src, dst);
        return;
      }
      try {
        inner.rename(src, dst);
      } catch (err) {
        errors.push(getErrnoCode(err) ?? String(err));
        throw err;
      }
      errors.push("EINTR");
      throw makeErrnoError("EINTR", "interrupted system call");
    },
  });
}

const MAY_HOLD_NOTE = "may still hold this process's record";

/**
 * A runtime in which the first rename onto `x.lock` runs and reports `code`. After that,
 * `failedListings` listings of `x.lock` fail.
 */
function createRefusedPublishRuntime(
  code: string,
  failedListings: number,
  config: FaultRuntimeConfig = {},
): {
  readonly rt: FaultRuntime;
  readonly lockPath: string;
  readonly seen: { token: string; listingsLeft: number };
} {
  const seen = { token: "", listingsLeft: 0 };
  const rt = createFaultRuntime({
    ...config,
    fsOverrides: (inner) => ({
      rename(src, dst) {
        inner.rename(src, dst);
        if (isHeldOf(dst, "x.lock") && seen.token === "") {
          seen.token = path.basename(src).replace(STAGE_NAME, "");
          seen.listingsLeft = failedListings;
          throw makeErrnoError(code, "rename ran and reported an error", dst);
        }
      },
      readdir(p) {
        if (isHeldOf(p, "x.lock") && seen.listingsLeft > 0) {
          seen.listingsLeft -= 1;
          throw makeErrnoError("EIO", "listing failed", p);
        }
        return inner.readdir(p);
      },
    }),
  });
  return { rt, lockPath: path.join(rt.rootDir, "x.lock"), seen };
}

/**
 * A call whose publish rename ran and reported `code`, and that could not list the lock, leaves
 * nothing behind when it ends by its timeout or by an abort in the poll sleep.
 */
export async function expectRefusedPublishRollsBack(
  code: string,
  ending: "timeout" | "sync abort" | "async abort",
  config: FaultRuntimeConfig = {},
): Promise<void> {
  const { rt, lockPath, seen } = createRefusedPublishRuntime(code, 1, config);
  try {
    const ctrl = new AbortController();
    const reason = new Error("cancelled");
    const ops = {
      ...rt.ops,
      clock: {
        ...rt.ops.clock,
        sleepSync(ms: number): void {
          rt.ops.clock.sleepSync(ms);
          ctrl.abort(reason);
        },
        async sleepAsync(ms: number, signal?: AbortSignal): Promise<void> {
          await rt.ops.clock.sleepAsync(ms, signal);
          ctrl.abort(reason);
          throwIfAborted(signal);
        },
      },
    };
    const options = { timeoutMs: ending === "timeout" ? 0 : 5000, signal: ctrl.signal };
    let err: unknown;
    try {
      if (ending === "async abort") {
        await acquireXflockWithOps(lockPath, options, ops);
      } else {
        acquireXflockSyncWithOps(lockPath, options, ops);
      }
    } catch (e) {
      err = e;
    }
    expect(seen.token).not.toBe("");
    expect(seen.listingsLeft).toBe(config.linuxSmb === true ? 1 : 0); // SMB never lists it.
    if (ending === "timeout") {
      expect(err).toBeInstanceOf(LockTimeoutError);
      expect((err as Error).message).not.toContain(MAY_HOLD_NOTE);
    } else {
      expect(err).toBe(reason);
      expect(reason.message).toBe("cancelled");
    }
    expect(entriesOf(rt.rootDir)).toEqual([]);
  } finally {
    rt.cleanup();
  }
}

/**
 * Inspect a lock while `call` on it is denied `denials` times, as Windows does while a deletion is
 * pending. The deletion ends just before call number `deletedAt`, counted from 0.
 */
function inspectDeniedLock(
  platform: "win32" | "linux",
  call: "lstat" | "readdir",
  denials: number,
  deletedAt = Infinity,
): { kind: string; raised: string | undefined; calls: number; sleeps: readonly number[] } {
  let calls = 0;
  const denyIfPending = (name: string, p: string): void => {
    if (name !== call || !isHeldOf(p, "x.lock")) {
      return;
    }
    if (calls === deletedAt) {
      fs.rmSync(p, { recursive: true });
    }
    calls += 1;
    if (calls <= denials) {
      throw makeErrnoError("EPERM", "deletion pending", p);
    }
  };
  const rt = createFaultRuntime({
    platform,
    fsOverrides: (inner) => ({
      lstat(p) {
        denyIfPending("lstat", p);
        return inner.lstat(p);
      },
      readdir(p) {
        denyIfPending("readdir", p);
        return inner.readdir(p);
      },
    }),
  });
  try {
    const lockPath = path.join(rt.rootDir, "x.lock");
    writeOwnerFile(lockPath);
    const { kind } = runSync(inspectLockPathGen(rt.ops, heldOf(lockPath)), rt.ops);
    const seen = { kind, calls, sleeps: [...rt.clock.sleeps] };
    let raised: string | undefined;
    if (denials === Infinity) {
      try {
        runSync(inspectLockPathGen(rt.ops, heldOf(lockPath), { raiseOnError: true }), rt.ops);
      } catch (err) {
        raised = getErrnoCode(err);
      }
    }
    return { ...seen, raised };
  } finally {
    rt.cleanup();
  }
}

export const FAULT_HANDLERS_IO: Readonly<Record<string, FaultHandler>> = {
  // ==== publish_commit (25) ====

  "nfs-close-enospc": () => {
    const closedFds = new Map<number, number>();
    let targetFd = -1;
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "closeenospc.lock");
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            const fd = rt.ops.fs.open(p, flags, mode);
            if (p.includes("owner-") && p.includes("stage-")) {
              targetFd = fd;
            }
            return fd;
          },
          close(fd: number) {
            closedFds.set(fd, (closedFds.get(fd) ?? 0) + 1);
            rt.ops.fs.close(fd);
            if (fd === targetFd) {
              throw makeErrnoError("ENOSPC", "deferred NFS writeback failed", lockPath);
            }
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("ENOSPC");
      }
      // Never double-closed, and the stage is cleaned up.
      expect(closedFds.get(targetFd)).toBe(1);
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);
      expect(fs.readdirSync(lockPath)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "lost-nfs3-commit-rename": () => {
    let injected = false;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "lostcommit.lock");
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            rt.baseFs.rename(src, dst);
            if (!injected && dst === heldOf(lockPath)) {
              injected = true;
              throw makeErrnoError("ENOENT", "lost NFSv3 RENAME reply", src);
            }
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
      expect(injected).toBe(true);
      expect(fs.existsSync(path.join(heldOf(lockPath), ownerFilename(lease.token)))).toBe(true);
      expect(lease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "publish-ok-but-lock-empty": () => {
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "emptied.lock");
      let lost: string[] = [];
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            rt.baseFs.rename(src, dst);
            if (dst === heldOf(lockPath) && lost.length === 0) {
              lost = fs.readdirSync(heldOf(lockPath));
              fs.unlinkSync(path.join(heldOf(lockPath), lost[0]!));
            }
          },
        },
      };
      expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, ops)).toThrow(
        LockTimeoutError,
      );
      expect(lost).toHaveLength(1);
      expect(entriesOf(rt.rootDir)).toEqual([]);

      lost = [];
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 10_000 }, ops);
      expect(lost).toHaveLength(1);
      expect(fs.readdirSync(heldOf(lockPath))).toEqual([ownerFilename(lease.token)]);
      expect(lease.releaseSync()).toBe(true);
      expect(entriesOf(rt.rootDir)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "publish-ok-but-record-unreachable": () => {
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "unreachable.lock");
      const replaced = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            rt.baseFs.rename(src, dst);
            if (dst === heldOf(lockPath)) {
              fs.rmSync(heldOf(lockPath), { recursive: true });
              fs.writeFileSync(heldOf(lockPath), "not a lock");
            }
          },
        },
      };
      expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, replaced)).toThrow(
        /lock path is not a directory/,
      );
      expect(fs.readFileSync(heldOf(lockPath), "utf8")).toBe("not a lock");
      fs.unlinkSync(heldOf(lockPath));

      for (const [code, timeoutMs] of ["ENOTDIR", "ELOOP", "ESTALE"].flatMap((code) => [
        [code, 0] as const,
        [code, 10_000] as const,
      ])) {
        let touched: string | undefined;
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            lutimes(p: string, a: number, m: number) {
              if (path.dirname(p) === heldOf(lockPath) && touched === undefined) {
                touched = path.basename(p);
                throw makeErrnoError(code, "record not reachable", p);
              }
              rt.baseFs.lutimes(p, a, m);
            },
          },
        };
        const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs }, ops);
        expect(touched).toBe(ownerFilename(lease.token));
        expect(fs.readdirSync(heldOf(lockPath))).toEqual([touched]);
        expect(lease.releaseSync()).toBe(true);
        expect(entriesOf(rt.rootDir)).toEqual([]);
      }
    } finally {
      rt.cleanup();
    }
  },

  "post-commit-base-exception-and-lazy-fs-probe": () => {
    let openProbeCount = 0;
    const rt = createFaultRuntime();
    try {
      // 1. Uncontended acquire with no expired entries does NOT create a retire-* fs-clock probe.
      const lock1 = path.join(rt.rootDir, "lazy.lock");
      const opsCount = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p.includes("retire-")) {
              openProbeCount += 1;
            }
            return rt.ops.fs.open(p, flags, mode);
          },
        },
      };
      const l1 = acquireXflockSyncWithOps(lock1, { timeoutMs: 500, fsync: false }, opsCount);
      expect(openProbeCount).toBe(0);
      expect(l1.releaseSync()).toBe(true);

      // 2. Exception right after commit rename (in post-commit touch) rolls back the committed lock!
      const lock2 = path.join(rt.rootDir, "postexc.lock");
      const opsThrow = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lutimes(p: string, a: number, m: number) {
            if (p === heldOf(lock2)) {
              throw new Error("post-commit boom");
            }
            rt.baseFs.lutimes(p, a, m);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(lock2, { timeoutMs: 0, fsync: false }, opsThrow),
      ).toThrow(/post-commit boom/);
      expect(fs.existsSync(heldOf(lock2))).toBe(false);
      expect(fs.readdirSync(lock2)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "post-commit-interrupt": () => {
    const rt = createFaultRuntime();
    try {
      // 1. Post-commit interrupt retires our committed lock cleanly.
      const lock1 = path.join(rt.rootDir, "postint.lock");
      const opsPost = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lutimes(p: string, a: number, m: number) {
            if (p === heldOf(lock1)) {
              throw new Error("SimulatedKeyboardInterrupt");
            }
            rt.baseFs.lutimes(p, a, m);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(lock1, { timeoutMs: 0, fsync: false }, opsPost),
      ).toThrow(/SimulatedKeyboardInterrupt/);
      expect(fs.existsSync(heldOf(lock1))).toBe(false);

      // 2. Pre-commit interrupt preserves existing holder's lock.
      const lock2 = path.join(rt.rootDir, "preint.lock");
      const existingTok = writeOwnerFile(lock2, {
        owner: { pid: 4242, start: TEST_SELF_START },
      });
      const opsPre = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(_src: string, _dst: string) {
            throw new Error("PreCommitInterrupt");
          },
        },
      };
      expect(() => acquireXflockSyncWithOps(lock2, { timeoutMs: 0, fsync: false }, opsPre)).toThrow(
        /PreCommitInterrupt/,
      );
      expect(fs.existsSync(path.join(heldOf(lock2), ownerFilename(existingTok)))).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "publish-that-ran-and-reported-eio-is-adopted": () => {
    for (const code of ["EIO", "ETIMEDOUT"]) {
      const { rt, lockPath } = createFailingPublishRuntime(code, 1, true);
      try {
        const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 500 }, rt.ops);
        expect(entriesOf(heldOf(lockPath))).toEqual([ownerFilename(lease.token)]);

        expect(lease.releaseSync()).toBe(true);
        expect(entriesOf(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }

      // It did not run, because another process holds the lock.
      const held = createFailingPublishRuntime(code, Infinity);
      try {
        const token = writeOwnerFile(held.lockPath, {
          owner: { pid: 4242, start: TEST_SELF_START },
        });
        const err = thrownBy(() =>
          acquireXflockSyncWithOps(held.lockPath, { timeoutMs: 50 }, held.rt.ops),
        );
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderToken).toBe(token);
        expect((err as Error).message).toContain(`publish refused with ${code}`);
        expect(entriesOf(heldOf(held.lockPath))).toEqual([ownerFilename(token)]);
      } finally {
        held.rt.cleanup();
      }
    }
  },

  "locktmp-deleted-by-hand": () => {
    // The lock directory can be deleted by hand only while it is empty, before an acquire makes
    // its stage there. Once `held` is in it, it cannot be, so a release never meets that.
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      let left = 1;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          mkdir(p: string, mode: number) {
            if (path.dirname(p) === lockPath && left > 0) {
              left -= 1;
              fs.rmdirSync(lockPath);
            }
            rt.baseFs.mkdir(p, mode);
          },
        },
      };
      fs.mkdirSync(lockPath);
      const held = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
      expect(left).toBe(0);
      expect(() => {
        fs.rmdirSync(lockPath);
      }).toThrow(expect.objectContaining({ code: "ENOTEMPTY" }));
      expect(held.releaseSync()).toBe(true);
      expect(fs.readdirSync(lockPath)).toEqual([]);

      // Every time: the acquire times out, and leaves nothing.
      left = Infinity;
      expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, ops)).toThrow(
        LockTimeoutError,
      );
      expect(entriesOf(rt.rootDir)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "ambiguous-commit-recovery-matrix": () => {
    const codes = ["ENOENT", "EEXIST", "ENOTEMPTY", "EIO", "ESTALE"] as const;
    for (const committed of [true, false]) {
      for (const code of codes) {
        const rt = createFaultRuntime({ verifiedLocal: false });
        try {
          const lockPath = path.join(rt.rootDir, `mat_${code}_${String(committed)}.lock`);
          let injected = false;
          const ops = {
            ...rt.ops,
            fs: {
              ...rt.ops.fs,
              rename(src: string, dst: string) {
                if (!injected && dst === heldOf(lockPath)) {
                  injected = true;
                  if (committed) {
                    rt.baseFs.rename(src, dst);
                  }
                  throw makeErrnoError(code, `injected ${code}`, dst);
                }
                rt.baseFs.rename(src, dst);
              },
            },
          };
          let released: boolean | null = null;
          try {
            const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
            released = lease.releaseSync();
          } catch (err) {
            expect(err).toBeInstanceOf(LockTimeoutError);
          }
          // The lock is held only if the rename ran, and nothing stays behind.
          expect([null, true]).toContain(released);
          expect(released === true && !committed).toBe(false);
          expect(fs.existsSync(heldOf(lockPath))).toBe(false);
        } finally {
          rt.cleanup();
        }
      }
    }
    // A pruner takes the stage of the first commit while another process holds the lock. The
    // waiter then looks for that token too, and still sees the holder.
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "held.lock");
      const holder = writeOwnerFile(lockPath, { owner: { pid: 4242, start: TEST_SELF_START } });
      let pruned = false;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (!pruned && dst === heldOf(lockPath)) {
              pruned = true;
              fs.rmSync(src, { recursive: true });
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      const options = { timeoutMs: 500, fsync: false };
      const err = thrownBy(() => acquireXflockSyncWithOps(lockPath, options, ops));
      expect(err).toBeInstanceOf(LockTimeoutError);
      expect((err as LockTimeoutError).holderToken).toBe(holder);
      expect(pruned).toBe(true);
      expect(fs.readdirSync(heldOf(lockPath))).toEqual([ownerFilename(holder)]);
    } finally {
      rt.cleanup();
    }
  },

  "stage-lost-while-building-restages": () => {
    for (const mode of ["mkdir_eexist", "open_enoent"] as const) {
      let triggered = false;
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, `restage_${mode}.lock`);
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            mkdir(p: string, modeArg: number, recursive?: boolean) {
              if (mode === "mkdir_eexist" && !triggered && path.basename(p).startsWith("stage-")) {
                triggered = true;
                rt.baseFs.mkdir(p, modeArg, recursive);
                throw makeErrnoError("EEXIST", "retransmitted MKDIR", p);
              }
              rt.baseFs.mkdir(p, modeArg, recursive);
            },
            open(p: string, flags: number, openMode?: number) {
              if (
                mode === "open_enoent" &&
                !triggered &&
                p.includes("stage-") &&
                p.includes("owner-")
              ) {
                triggered = true;
                fs.rmSync(path.dirname(p), { recursive: true, force: true });
                throw makeErrnoError("ENOENT", "stage pruned mid-build", p);
              }
              return rt.ops.fs.open(p, flags, openMode);
            },
          },
        };
        const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 500, fsync: false }, ops);
        expect(triggered).toBe(true);
        expect(lease.releaseSync()).toBe(true);
      } finally {
        rt.cleanup();
      }
    }
  },

  "flush-error-never-confused-for-vanished-stage": () => {
    for (const code of ["ENOENT", "EEXIST", "EIO"]) {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, `flush_${code}.lock`);
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            fsync() {
              throw makeErrnoError(code, `fsync failed with ${code}`);
            },
          },
        };
        try {
          acquireXflockSyncWithOps(lockPath, { timeoutMs: 5000, fsync: true }, ops);
          expect.unreachable();
        } catch (err) {
          expect(err).not.toBeInstanceOf(LockTimeoutError);
          expect(getErrnoCode(err)).toBe(code);
        }
        // Failed immediately without spinning to timeout.
        expect(rt.clock.sleeps.length).toBe(0);
      } finally {
        rt.cleanup();
      }
    }
  },

  "record-durable-fsync-before-commit": () => {
    const trace: string[] = [];
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "durable.lock");
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          fsync(fd: number) {
            trace.push(`fsync:${fd}`);
            rt.baseFs.fsync(fd);
          },
          rename(src: string, dst: string) {
            trace.push(`rename:${path.basename(dst)}`);
            rt.baseFs.rename(src, dst);
          },
        },
      };
      const l1 = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: true }, ops);
      const renameIdx = trace.indexOf("rename:durable.lock");
      const fsyncsBefore = trace.slice(0, renameIdx).filter((e) => e.startsWith("fsync:"));
      // File fsync + POSIX stage directory fsync both happen strictly before commit rename.
      expect(fsyncsBefore.length).toBe(2);
      expect(l1.releaseSync()).toBe(true);

      trace.length = 0;
      const l2 = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
      expect(trace.filter((e) => e.startsWith("fsync:")).length).toBe(0);
      expect(l2.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "failed-acquire-unreconciled-names-token": () => {
    // The acquirer cannot see that it has the lock, and cannot release it.
    const { rt, lockPath } = createFailingPublishRuntime("EIO", 1, true, {
      fsOverrides: (inner) => ({
        readdir(p) {
          if (isHeldOf(p, "x.lock")) {
            throw makeErrnoError("EIO", "listing failed", p);
          }
          return inner.readdir(p);
        },
      }),
    });
    try {
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (path.basename(dst).startsWith("retire-")) {
              throw makeErrnoError("EIO", "rollback also failed", dst);
            }
            rt.ops.fs.rename(src, dst);
          },
        },
      };
      const err = thrownBy(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, ops));
      const token = OWNER_FILE_RE.exec(fs.readdirSync(heldOf(lockPath))[0]!)![1]!;
      expect((err as Error).message).toContain(`${MAY_HOLD_NOTE} (token=${token})`);
      expect((err as Error).message).toContain("releaseXflock(");
      expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
      expect(entriesOf(rt.rootDir)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "regular-file-at-lock-skips-cleanup-release": () => {
    let inspectCalls = 0;
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "regfile.lock");
      fs.mkdirSync(lockPath);
      fs.writeFileSync(heldOf(lockPath), "not a dir");
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir(p: string) {
            if (p === heldOf(lockPath)) {
              inspectCalls += 1;
            }
            return rt.baseFs.readdir(p);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 100, fsync: false }, ops);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("ENOTDIR");
      }
      // No release / inspect rollback attempts on lockPath.
      expect(inspectCalls).toBe(0);
    } finally {
      rt.cleanup();
    }
  },

  "handoff-flush-dir-open-and-post-commit-interrupt-matrix": () => {
    const rt = createFaultRuntime();
    try {
      // 1. EIO opening stageDir under fsync=true propagates immediately.
      const lock1 = path.join(rt.rootDir, "h1.lock");
      const opsDirEio = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (path.basename(p).startsWith("stage-")) {
              throw makeErrnoError("EIO", "stage dir open EIO", p);
            }
            return rt.ops.fs.open(p, flags, mode);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lock1, { timeoutMs: 500, fsync: true }, opsDirEio);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("EIO");
      }

      // 2. Interrupt during post-commit prune with one transient EIO on rollback retires cleanly.
      const lock2 = path.join(rt.rootDir, "h2.lock");
      let rollbackEio = true;
      const opsPruneInt = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          scanDir() {
            throw new Error("InterruptInPrune");
          },
          rename(src: string, dst: string) {
            if (src.includes("owner-") && rollbackEio) {
              rollbackEio = false;
              throw makeErrnoError("EIO", "transient rollback EIO", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      // Put an entry in the lock directory, so that the post-commit prune scans it.
      fs.mkdirSync(lock2, { recursive: true });
      fs.writeFileSync(path.join(lock2, "keep"), "x");
      expect(() =>
        acquireXflockSyncWithOps(lock2, { timeoutMs: 500, fsync: false }, opsPruneInt),
      ).toThrow(/InterruptInPrune/);
      expect(fs.existsSync(heldOf(lock2))).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "empty-lock-recovery-platform-agnostic-and-win-delete-pending": () => {
    const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
    try {
      // 1. Empty <lock> where rename refuses EEXIST is removed via rmdir even at timeout=0!
      const lock1 = path.join(rt.rootDir, "empty1.lock");
      fs.mkdirSync(heldOf(lock1), { recursive: true });
      const opsRefuseEmpty = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lock1) && fs.existsSync(heldOf(lock1))) {
              throw makeErrnoError("EEXIST", "NTFS refuses rename onto empty dir", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lock1, { timeoutMs: 0, fsync: false }, opsRefuseEmpty);
      expect(lease.releaseSync()).toBe(true);

      // 2. Unremovable empty <lock> times out with holderState="contended".
      const lock2 = path.join(rt.rootDir, "empty2.lock");
      fs.mkdirSync(heldOf(lock2), { recursive: true });
      const opsUnremovable = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lock2)) {
              throw makeErrnoError("EEXIST", "exists", dst);
            }
            rt.baseFs.rename(src, dst);
          },
          rmdir(p: string) {
            if (p === heldOf(lock2)) {
              throw makeErrnoError("EBUSY", "open handle", p);
            }
            rt.baseFs.rmdir(p);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(
          lock2,
          { timeoutMs: 20, pollIntervalMs: 10, fsync: false },
          opsUnremovable,
        );
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("contended");
      }
    } finally {
      rt.cleanup();
    }

    // 3. Windows denies calls on a lock while its deletion is pending.
    for (const call of ["lstat", "readdir"] as const) {
      // A short denial hides neither the holder nor, after the deletion, that the lock is gone.
      expect(inspectDeniedLock("win32", call, 2), call).toMatchObject({
        kind: "valid",
        sleeps: [10, 10],
      });
      expect(inspectDeniedLock("win32", call, 2, 1), call).toMatchObject({ kind: "absent" });
      // A lasting one ends after 50 ms, and does not say that the lock is free.
      expect(inspectDeniedLock("win32", call, Infinity), call).toEqual({
        kind: "io_error",
        raised: "EPERM",
        calls: 6,
        sleeps: [10, 10, 10, 10, 10],
      });
      // Elsewhere a denial does not end by itself.
      expect(inspectDeniedLock("linux", call, Infinity), call).toEqual({
        kind: "io_error",
        raised: "EPERM",
        calls: 1,
        sleeps: [],
      });
    }

    // 4. It also refuses to publish over that lock, although it shows no lock.
    for (const [denials, timeoutMs] of [
      [3, 5000],
      [Infinity, 200],
    ] as const) {
      let publishes = 0;
      const rtPending = createFaultRuntime({
        platform: "win32",
        fsOverrides: (inner) => ({
          rename(src, dst) {
            if (isHeldOf(dst, "x.lock")) {
              publishes += 1;
              if (publishes <= denials) {
                throw makeErrnoError("EPERM", "deletion pending", dst);
              }
            }
            inner.rename(src, dst);
          },
        }),
      });
      try {
        const acquire = (): XfLock =>
          acquireXflockSyncWithOps(
            path.join(rtPending.rootDir, "x.lock"),
            { timeoutMs, fsync: false },
            rtPending.ops,
          );
        if (denials === Infinity) {
          expect(acquire).toThrow(LockTimeoutError);
          expect(publishes).toBeLessThan(50);
        } else {
          expect(acquire().releaseSync()).toBe(true);
          expect(publishes).toBe(denials + 1);
        }
        const slept = rtPending.clock.sleeps.reduce((sum, ms) => sum + ms, 0);
        expect(slept).toBeGreaterThan(0);
        expect(slept).toBeLessThan(300);
        expect(entriesOf(rtPending.rootDir)).toEqual([]);
      } finally {
        rtPending.cleanup();
      }
    }
  },

  "commit-posix-ebusy-consecutive-absent-backoff": () => {
    const rt = createFaultRuntime();
    try {
      const lock1 = path.join(rt.rootDir, "ebusy.lock");
      const opsEbusy = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lock1)) {
              throw makeErrnoError("EBUSY", "mount busy", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(
          lock1,
          { timeoutMs: 50, pollIntervalMs: 10, fsync: false },
          opsEbusy,
        );
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
      }
      expect(rt.clock.sleeps.length).toBeGreaterThanOrEqual(2);
    } finally {
      rt.cleanup();
    }
  },

  "failed-empty-dir-rmdir-sleeps-with-jitter": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "emptyspin.lock");
      fs.mkdirSync(heldOf(lockPath), { recursive: true });
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lockPath)) {
              throw makeErrnoError("EEXIST", "empty exists", dst);
            }
            rt.baseFs.rename(src, dst);
          },
          rmdir(p: string) {
            if (p === heldOf(lockPath)) {
              throw makeErrnoError("EBUSY", "mount point", p);
            }
            rt.baseFs.rmdir(p);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(
          lockPath,
          { timeoutMs: 100, pollIntervalMs: 25, fsync: false },
          ops,
        ),
      ).toThrow(LockTimeoutError);
      expect(rt.clock.sleeps.length).toBeGreaterThanOrEqual(4);
    } finally {
      rt.cleanup();
    }
  },

  "lost-reply-eexist-enotempty-completes-handoff": () => {
    for (const code of ["EEXIST", "ENOTEMPTY"]) {
      let fired = false;
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, `lost_${code}.lock`);
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            rename(src: string, dst: string) {
              if (!fired && dst === heldOf(lockPath)) {
                fired = true;
                rt.baseFs.rename(src, dst);
                throw makeErrnoError(code, `lost reply ${code}`, dst);
              }
              rt.baseFs.rename(src, dst);
            },
          },
        };
        const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
        expect(fired).toBe(true);
        expect(lease.releaseSync()).toBe(true);
      } finally {
        rt.cleanup();
      }
    }
  },

  "commit-rename-transient-enoent-revalidates-and-retries": () => {
    let fails = 2;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "p9.lock");
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lockPath) && fails > 0) {
              fails -= 1;
              throw makeErrnoError("ENOENT", "9p transient ENOENT", src);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 500, fsync: false }, ops);
      expect(fails).toBe(0);
      expect(lease.releaseSync()).toBe(true);

      // A lasting refusal ends at the deadline.
      const lock2 = path.join(rt.rootDir, "p9perm.lock");
      const opsPerm = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lock2)) {
              throw makeErrnoError("ENOENT", "persistent ENOENT", src);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(lock2, { timeoutMs: 500, fsync: false }, opsPerm),
      ).toThrow(LockTimeoutError);
    } finally {
      rt.cleanup();
    }
  },

  "acquire-lost-reply-never-leaves-orphan-lock": () => {
    let renameFired = false;
    let fakeAbsentOnce = true;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "noorphan.lock");
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (!renameFired && dst === heldOf(lockPath)) {
              renameFired = true;
              rt.baseFs.rename(src, dst);
              throw makeErrnoError("ENOENT", "lost reply", src);
            }
            rt.baseFs.rename(src, dst);
          },
          lstat(p: string) {
            if (renameFired && fakeAbsentOnce && p === heldOf(lockPath)) {
              fakeAbsentOnce = false;
              throw makeErrnoError("ENOENT", "stale negative dentry", p);
            }
            return rt.baseFs.lstat(p);
          },
        },
      };
      try {
        const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
        // Adopted its own committed lock!
        expect(lease.releaseSync()).toBe(true);
      } catch {
        // Or rolled it back cleanly — never orphaned!
      }
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "staging-failure-honors-timeout-and-names-cause": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "stagefail.lock");
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          mkdir(p: string, mode: number, recursive?: boolean) {
            if (path.basename(p).startsWith("stage-")) {
              throw makeErrnoError("ENOENT", "lock directory vanished", p);
            }
            rt.baseFs.mkdir(p, mode, recursive);
          },
        },
      };
      for (const timeoutMs of [0, 100]) {
        try {
          acquireXflockSyncWithOps(lockPath, { timeoutMs, fsync: false }, ops);
          expect.unreachable();
        } catch (err) {
          expect(err).toBeInstanceOf(LockTimeoutError);
          const te = err as LockTimeoutError;
          expect(te.message).toContain("could not prepare the lock");
          expect(te.holderState).toBe("contended");
        }
      }
    } finally {
      rt.cleanup();
    }
  },

  "enotdir-after-committed-rename-restage-sleep-and-reentrant-prune": () => {
    let committed = false;
    const rt = createFaultRuntime();
    try {
      // 1. NotADirectoryError after commit rename succeeded -> the next attempt finds the lock.
      const lockPath = path.join(rt.rootDir, "enotdir_post.lock");
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (!committed && dst === heldOf(lockPath)) {
              committed = true;
              rt.baseFs.rename(src, dst);
              throw makeErrnoError("ENOTDIR", "spurious post-commit ENOTDIR", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
      expect(lease.releaseSync()).toBe(true);
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);

      // 2. Repeated restaging sleeps rather than spinning!
      const lock2 = path.join(rt.rootDir, "restage_sleep.lock");
      const opsRestage = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          mkdir(p: string, mode: number, recursive?: boolean) {
            if (path.basename(p).startsWith("stage-")) {
              throw makeErrnoError("EEXIST", "retransmitted MKDIR loop", p);
            }
            rt.baseFs.mkdir(p, mode, recursive);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(lock2, { timeoutMs: 50, fsync: false }, opsRestage),
      ).toThrow(LockTimeoutError);
      expect(rt.clock.sleeps.length).toBeGreaterThanOrEqual(4);
    } finally {
      rt.cleanup();
    }
  },

  "applied-publish-refused-timeout-rolls-back": async () => {
    for (const config of EACH_PLATFORM) {
      for (const code of ["EEXIST", "ENOTEMPTY", "EACCES", "EPERM", "EBUSY"]) {
        await expectRefusedPublishRollsBack(code, "timeout", config);
      }
    }
  },

  "applied-publish-unproven-stage-rolls-back": () => {
    for (const refused of ["stage", "lock directory"]) {
      for (const refusal of ["ESTALE", "EIO", "EPERM"]) {
        for (const reported of ["ENOTEMPTY", "ENOENT"]) {
          const { rt, lockPath, seen } = createRefusedPublishRuntime(
            reported,
            reported === "ENOTEMPTY" ? 1 : 0,
            { verifiedLocal: false },
          );
          try {
            const cached = new Map<string, StatInfo>();
            let refusals = 0;
            const ops: RuntimeOps = {
              ...rt.ops,
              fs: {
                ...rt.ops.fs,
                rename(src, dst) {
                  if (dst === heldOf(lockPath)) {
                    cached.set(src, rt.ops.fs.lstat(src));
                  }
                  rt.ops.fs.rename(src, dst);
                },
                lstat: (p) => cached.get(p) ?? rt.ops.fs.lstat(p),
                lutimes(p, atimeS, mtimeS) {
                  const isStage = cached.has(p);
                  if (refused === "stage" ? isStage : cached.size > 0 && p === lockPath) {
                    refusals += 1;
                    throw makeErrnoError(refusal, "timestamp not set", p);
                  }
                  if (!isStage) {
                    rt.ops.fs.lutimes(p, atimeS, mtimeS);
                  }
                },
              },
            };
            if (reported === "ENOENT") {
              const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, ops);
              expect(lease.token).toBe(seen.token);
              expect(lease.releaseSync()).toBe(true);
            } else {
              let err: unknown;
              try {
                acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, ops);
              } catch (e) {
                err = e;
              }
              expect(err).toBeInstanceOf(LockTimeoutError);
              expect((err as Error).message).not.toContain(MAY_HOLD_NOTE);
              expect(refusals).toBeGreaterThan(0);
            }
            expect(seen.listingsLeft).toBe(0);
            expect(entriesOf(rt.rootDir)).toEqual([]);
          } finally {
            rt.cleanup();
          }
        }
      }
    }
  },

  "applied-publish-refused-unreadable-rolls-back": () => {
    for (const code of ["ENOTEMPTY", "EACCES"]) {
      const { rt, lockPath, seen } = createRefusedPublishRuntime(code, Infinity);
      try {
        const err = thrownBy(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, rt.ops));
        expect(seen.token).not.toBe("");
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as Error).message).not.toContain(MAY_HOLD_NOTE);
        expect(entriesOf(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }
    }
  },

  "applied-publish-refused-interrupt-rolls-back": async () => {
    for (const code of ["ENOTEMPTY", "EACCES"]) {
      await expectRefusedPublishRollsBack(code, "sync abort");
      await expectRefusedPublishRollsBack(code, "async abort");
    }
  },

  "plain-timeout-runs-no-rollback": () => {
    for (const config of EACH_PLATFORM) {
      for (const holderState of ["valid", "unreadable", "invalid"]) {
        const renames: string[] = [];
        let listings = 0;
        const rt = createFaultRuntime({
          ...config,
          fsOverrides: (inner) => ({
            rename(src, dst) {
              renames.push(path.basename(dst));
              listings = 0;
              inner.rename(src, dst);
            },
            readdir(p) {
              if (isHeldOf(p, "x.lock")) {
                listings += 1;
                if (holderState === "unreadable") {
                  throw makeErrnoError("EACCES", "listing refused", p);
                }
              }
              return inner.readdir(p);
            },
          }),
        });
        try {
          const lockPath = path.join(rt.rootDir, "x.lock");
          const holder = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, rt.ops);
          const record = path.join(heldOf(lockPath), ownerFilename(holder.token));
          if (holderState === "invalid") {
            fs.writeFileSync(record, "{");
          }
          const before = [fs.readFileSync(record), fs.lstatSync(heldOf(lockPath)).mtimeMs];
          renames.length = 0;
          let err: unknown;
          try {
            acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, rt.ops);
          } catch (e) {
            err = e;
          }
          expect(err).toBeInstanceOf(LockTimeoutError);
          expect((err as Error).message).not.toContain(MAY_HOLD_NOTE);
          expect(renames).toEqual(["held"]);
          // On Windows, the one inspection repeats a refused listing: a deletion may be pending.
          const repeats = holderState === "unreadable" && config.platform === "win32" ? 5 : 0;
          expect(listings).toBe(1 + repeats);
          expect(rt.clock.sleeps).toHaveLength(repeats);
          expect([fs.readFileSync(record), fs.lstatSync(heldOf(lockPath)).mtimeMs]).toEqual(before);
          expect(entriesOf(rt.rootDir)).toEqual(["x.lock"]);
        } finally {
          rt.cleanup();
        }
      }
    }
  },

  // ==== release_retire (23) ====

  "release-neither-lists-the-lock-nor-reads-the-record": () => {
    const denied: string[] = [];
    const rt = createFaultRuntime({
      fsOverrides: (inner) => ({
        readdir(p) {
          if (isHeldOf(p, "x.lock")) {
            denied.push(p);
            throw makeErrnoError("EACCES", "unreadable directory", p);
          }
          return inner.readdir(p);
        },
        open(p, flags, mode) {
          if (isHeldOf(path.dirname(p), "x.lock")) {
            denied.push(p);
            throw makeErrnoError("EACCES", "unreadable record", p);
          }
          return inner.open(p, flags, mode);
        },
      }),
    });
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const token = writeOwnerFile(lockPath);
      fs.writeFileSync(path.join(heldOf(lockPath), ownerFilename(token)), "{corrupt");
      const err = thrownBy(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, rt.ops));
      expect(err).toBeInstanceOf(LockTimeoutError);
      expect((err as LockTimeoutError).holderState).toBe("unknown");
      expect(denied).toEqual([heldOf(lockPath)]);
      expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
      expect(denied).toEqual([heldOf(lockPath)]);
      expect(entriesOf(rt.rootDir)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "release-lists-a-nonempty-lock-only-off-smb": () => {
    for (const linuxSmb of [true, false]) {
      const { rt, lockPath, state } = createFailingPublishRuntime("", 0, false, { linuxSmb });
      try {
        const token = writeOwnerFile(lockPath);
        fs.writeFileSync(path.join(heldOf(lockPath), "notes.txt"), "keep");
        const release = () => releaseXflockSyncWithOps(lockPath, { token }, rt.ops);
        if (linuxSmb) {
          expect(release()).toBe(true);
        } else {
          expect(release).toThrow(/unexpected foreign entries remain: 'notes.txt'/);
        }
        expect(state.lists).toBe(linuxSmb ? 0 : 1);
        expect(entriesOf(heldOf(lockPath))).toEqual(["notes.txt"]);
      } finally {
        rt.cleanup();
      }
    }
  },

  "displaced-release-symlink-touch-and-stale-fd-order": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "displaced.lock");
      const l1 = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
      expect(releaseXflockSyncWithOps(lockPath, { token: l1.token }, rt.ops)).toBe(true);
      const l2 = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
      // Displaced l1 returns false without disturbing successor l2!
      expect(l1.releaseSync()).toBe(false);
      expect(fs.existsSync(path.join(heldOf(lockPath), ownerFilename(l2.token)))).toBe(true);
      expect(l2.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "operator-release-unwritable-parent-or-erofs": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "erofs.lock");
      const tok = writeOwnerFile(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string) {
            throw makeErrnoError("EROFS", "read-only filesystem", src);
          },
        },
      };
      try {
        releaseXflockSyncWithOps(lockPath, { token: tok }, ops);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("EROFS");
      }
      expect(fs.existsSync(path.join(heldOf(lockPath), ownerFilename(tok)))).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "delayed-self-release-subprocess-preserves-successor": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "delayed.lock");
      const tok1 = writeOwnerFile(lockPath);
      let tok2 = "";
      let swapped = false;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (!swapped && src === path.join(heldOf(lockPath), ownerFilename(tok1))) {
              swapped = true;
              // Another process reclaims tok1 and installs successor tok2 right before retire rename!
              fs.unlinkSync(src);
              tok2 = writeOwnerFile(lockPath, {
                owner: { pid: 4242, start: TEST_SELF_START },
              });
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok1 }, ops)).toBe(false);
      expect(swapped).toBe(true);
      expect(fs.existsSync(path.join(heldOf(lockPath), ownerFilename(tok2)))).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "scoped-exit-propagates-release-oserror-preserves-body": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "scoped.lock");
      let failRelease = false;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (failRelease && src.includes("owner-")) {
              throw makeErrnoError("EIO", "release disk error", src);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };

      // 1. Normal exit propagates release OSError.
      let tok1 = "";
      expect(() => {
        withXflockSyncWithOps(
          lockPath,
          { timeoutMs: 0, fsync: false },
          (lk) => {
            tok1 = lk.token;
            failRelease = true;
          },
          ops,
        );
      }).toThrow(/release disk error/);
      failRelease = false;
      expect(releaseXflockSyncWithOps(lockPath, { token: tok1 }, rt.ops)).toBe(true);

      // 2. Body error takes precedence while release failure note is attached.
      let tok2 = "";
      try {
        withXflockSyncWithOps(
          lockPath,
          { timeoutMs: 0, fsync: false },
          (lk) => {
            tok2 = lk.token;
            failRelease = true;
            throw new Error("BodyFailure");
          },
          ops,
        );
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(Error);
        expect((err as Error).message).toContain("BodyFailure");
        expect((err as Error).message).toContain(tok2);
      }
      failRelease = false;
      expect(releaseXflockSyncWithOps(lockPath, { token: tok2 }, rt.ops)).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "lost-nfs3-retire-rename": () => {
    let injected = false;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "lostretire.lock");
      const tok = writeOwnerFile(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            rt.baseFs.rename(src, dst);
            if (!injected && src.includes("owner-")) {
              injected = true;
              throw makeErrnoError("ENOENT", "lost retire reply", src);
            }
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      expect(injected).toBe(true);
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);
      expect(fs.readdirSync(lockPath)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "release-retries-transient-denials": () => {
    for (const code of ["EACCES", "EPERM", "EBUSY"]) {
      let fails = 2;
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, `rel_${code}.lock`);
        const tok = writeOwnerFile(lockPath);
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            rename(src: string, dst: string) {
              if (src.includes("owner-") && fails > 0) {
                fails -= 1;
                throw makeErrnoError(code, `transient ${code}`, dst);
              }
              rt.baseFs.rename(src, dst);
            },
          },
        };
        expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
        expect(fails).toBe(0);
      } finally {
        rt.cleanup();
      }
    }
  },

  "persistent-release-denial-raises-with-hint": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "permdenied.lock");
      const tok = writeOwnerFile(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (src.includes("owner-")) {
              throw makeErrnoError("EACCES", "permanent denial", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      try {
        releaseXflockSyncWithOps(lockPath, { token: tok }, ops);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("EACCES");
        expect((err as Error).message).toContain("umask 002");
      }
      expect(fs.existsSync(path.join(heldOf(lockPath), ownerFilename(tok)))).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "delayed-operator-stale-name-preserves-successor": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "staleop.lock");
      const deadTok = newLockToken();
      const sLease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
      expect(releaseXflockSyncWithOps(lockPath, { token: deadTok }, rt.ops)).toBe(false);
      expect(fs.existsSync(path.join(heldOf(lockPath), ownerFilename(sLease.token)))).toBe(true);
      expect(sLease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "release-ordering-zero-open-dir-fds-and-nfs-silly-rename": () => {
    const trace: string[] = [];
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "orderrel.lock");
      const tok = writeOwnerFile(lockPath);
      const silly = path.join(lockPath, ".nfs000000000000000100000001");
      fs.writeFileSync(silly, "in-use");

      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            trace.push(`rename:${path.basename(src)}->${path.basename(dst)}`);
            rt.baseFs.rename(src, dst);
          },
          rmdir(p: string) {
            trace.push(`rmdir:${path.basename(p)}`);
            rt.baseFs.rmdir(p);
          },
          unlink(p: string) {
            trace.push(`unlink:${path.basename(p)}`);
            rt.baseFs.unlink(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      const rmdirLock = trace.indexOf("rmdir:held");
      const unlinkRetire = trace.findIndex((e) => e.startsWith("unlink:retire-"));
      expect(rmdirLock).toBeGreaterThanOrEqual(0);
      expect(unlinkRetire).toBeGreaterThan(rmdirLock);
      expect(trace).not.toContain("rmdir:orderrel.lock");
      // .nfs* silly-rename file completely untouched!
      expect(fs.existsSync(silly)).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "retire-lock-caps-retry-window-at-win-retry": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "capretry.lock");
      writeOwnerFile(lockPath, { owner: { pid: 77777 } });
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (src.includes("owner-")) {
              throw makeErrnoError("EACCES", "persistent denial", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      // Acquire timeout = 5000ms, pollInterval = 500ms -> inner retire retry caps at 1000ms and yields to 500ms outer poll.
      expect(() =>
        acquireXflockSyncWithOps(
          lockPath,
          { timeoutMs: 5000, pollIntervalMs: 500, reclaimDead: true, fsync: false },
          ops,
        ),
      ).toThrow(LockTimeoutError);
      expect(rt.clock.sleeps.some((s) => s >= 250)).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "release-successor-before-rmdir-returns-true": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "succ.lock");
      const tok1 = writeOwnerFile(lockPath);
      let tok2 = "";
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rmdir(p: string) {
            if (p === heldOf(lockPath) && tok2 === "") {
              // Successor acquires lock right before rmdir!
              tok2 = writeOwnerFile(lockPath, {
                owner: { pid: 4242, start: TEST_SELF_START },
              });
            }
            rt.baseFs.rmdir(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok1 }, ops)).toBe(true);
      expect(fs.existsSync(path.join(heldOf(lockPath), ownerFilename(tok2)))).toBe(true);
      expect(fs.readdirSync(lockPath)).toEqual(["held"]);
    } finally {
      rt.cleanup();
    }
  },

  "release-full-disk-direct-unlink-fallback": () => {
    for (const code of ["ENOSPC", "EDQUOT"]) {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        const token = writeOwnerFile(lockPath);
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            rename(_src: string, dst: string) {
              throw makeErrnoError(code, "the disk is full", dst);
            },
          },
        };
        expect(releaseXflockSyncWithOps(lockPath, { token }, ops)).toBe(true);
        expect(entriesOf(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }
    }
  },

  "release-rename-enospc-fallback-and-body-note": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "renenospc.lock");
      const tok = writeOwnerFile(lockPath);
      fs.mkdirSync(lockPath, { recursive: true });
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (src.includes("owner-")) {
              throw makeErrnoError("ENOSPC", "disk full on retire rename", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);

      // When fallback unlink ALSO fails during body unwind, body exception gets token note.
      const lock2 = path.join(rt.rootDir, "renenospc2.lock");
      let activeTok = "";
      let failExit = false;
      const opsBothFail = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (failExit && src.includes("owner-")) {
              throw makeErrnoError("ENOSPC", "disk full", dst);
            }
            rt.baseFs.rename(src, dst);
          },
          unlink(p: string) {
            if (failExit && p.includes("owner-")) {
              throw makeErrnoError("EIO", "unlink failed", p);
            }
            rt.baseFs.unlink(p);
          },
        },
      };
      try {
        withXflockSyncWithOps(
          lock2,
          { timeoutMs: 0, fsync: false },
          (lk) => {
            activeTok = lk.token;
            failExit = true;
            throw new Error("CriticalSectionCrash");
          },
          opsBothFail,
        );
        expect.unreachable();
      } catch (err) {
        expect((err as Error).message).toContain("CriticalSectionCrash");
        expect((err as Error).message).toContain(activeTok);
      }
      failExit = false;
      expect(releaseXflockSyncWithOps(lock2, { token: activeTok }, rt.ops)).toBe(true);
    } finally {
      rt.cleanup();
    }
  },

  "release-succeeds-across-remount-dev-ino": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "remount.lock");
      withXflockSyncWithOps(
        lockPath,
        { timeoutMs: 0, fsync: false },
        () => {
          // After a remount, the same lock has another file ID.
          fs.cpSync(heldOf(lockPath), `${lockPath}.copy`, { recursive: true });
          fs.rmSync(heldOf(lockPath), { recursive: true });
          fs.renameSync(`${lockPath}.copy`, heldOf(lockPath));
        },
        rt.ops,
      );
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "with-block-wrong-loss-retryable-by-token": () => {
    let reportAbsent = false;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "wrongloss.lock");
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            if (p === heldOf(lockPath) && reportAbsent) {
              throw makeErrnoError("ENOENT", "repeated stale ENOENT", p);
            }
            return rt.baseFs.lstat(p);
          },
        },
      };
      let lostErr: LockLostError | null = null;
      let capturedHandle: { releaseSync(): boolean } | null = null;
      try {
        withXflockSyncWithOps(
          lockPath,
          { timeoutMs: 0, fsync: false },
          (handle) => {
            capturedHandle = handle;
            reportAbsent = true;
          },
          ops,
        );
      } catch (err) {
        expect(err).toBeInstanceOf(LockLostError);
        lostErr = err as LockLostError;
      } finally {
        reportAbsent = false;
      }
      expect(lostErr).not.toBeNull();
      expect(fs.existsSync(heldOf(lockPath))).toBe(true);
      // Both handle.releaseSync() and operator releaseXflockSync(path, { token }) can retry!
      expect(capturedHandle).not.toBeNull();
      expect(releaseXflockSyncWithOps(lostErr!.lockPath, { token: lostErr!.token }, rt.ops)).toBe(
        true,
      );
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "release-receipt-proves-release-after-error": () => {
    const cases = [
      { reported: "EIO", linuxSmb: true, firstReceiptReadFails: true },
      { reported: "ENOENT", linuxSmb: false, firstReceiptReadFails: true },
      ...[
        "EACCES",
        "EBUSY",
        "EIO",
        "ETIMEDOUT",
        "EROFS",
        "ENOTDIR",
        "EEXIST",
        "ENOTEMPTY",
        "ENOSPC",
      ].map((reported) => ({ reported, linuxSmb: false, firstReceiptReadFails: false })),
    ];
    for (const { reported, linuxSmb, firstReceiptReadFails } of cases) {
      const label = `${reported}, linuxSmb=${String(linuxSmb)}`;
      const rt = createFaultRuntime({ linuxSmb });
      try {
        const lockPath = path.join(rt.rootDir, "rcpt_err.lock");
        const tok = writeOwnerFile(lockPath);
        let retireRenames = 0;
        let receiptOpens = 0;
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            rename(src: string, dst: string) {
              rt.baseFs.rename(src, dst);
              if (src.includes("owner-")) {
                retireRenames += 1;
                throw makeErrnoError(reported, "error after commit", dst);
              }
            },
            open(p: string, flags: number, mode?: number) {
              if (p.includes("retire-")) {
                receiptOpens += 1;
                if (firstReceiptReadFails && receiptOpens === 1) {
                  throw makeErrnoError("EIO", "transient receipt read EIO", p);
                }
              }
              return rt.ops.fs.open(p, flags, mode);
            },
          },
        };
        expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops), label).toBe(true);
        expect(retireRenames, label).toBe(1);
        expect(receiptOpens, label).toBe(firstReceiptReadFails ? 2 : 1);
        // Neither `held` nor the receipt is left.
        expect(entriesOf(rt.rootDir), label).toEqual([]);
      } finally {
        rt.cleanup();
      }
    }
  },

  "release-survives-two-wrong-enoent-answers": () => {
    // On a full disk the wrong answers come after the retire rename failed, and the unlink of
    // the record in place gives one more.
    for (const fullDisk of [false, true]) {
      const wrong = { lstat: 0, unlink: 0 };
      let armed = !fullDisk;
      const rt = createFaultRuntime({ verifiedLocal: false });
      try {
        const lockPath = path.join(rt.rootDir, `two_enoent_${String(fullDisk)}.lock`);
        const tok = writeOwnerFile(lockPath);
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            rename(src: string, dst: string) {
              if (fullDisk) {
                armed = true;
                throw makeErrnoError("ENOSPC", "full disk", dst);
              }
              rt.baseFs.rename(src, dst);
            },
            lstat(p: string) {
              if (armed && p === heldOf(lockPath) && wrong.lstat < 2) {
                wrong.lstat += 1;
                throw makeErrnoError("ENOENT", "spurious ENOENT", p);
              }
              return rt.baseFs.lstat(p);
            },
            unlink(p: string) {
              if (fullDisk && path.dirname(p) === heldOf(lockPath) && wrong.unlink < 1) {
                wrong.unlink += 1;
                throw makeErrnoError("ENOENT", "spurious ENOENT", p);
              }
              rt.baseFs.unlink(p);
            },
          },
        };
        expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
        expect(wrong).toEqual({ lstat: 2, unlink: fullDisk ? 1 : 0 });
        expect(fs.existsSync(heldOf(lockPath))).toBe(false);
      } finally {
        rt.cleanup();
      }
    }
  },

  "full-disk-release-finds-own-rename-receipt": () => {
    let renameFired = false;
    const rt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rt.rootDir, "fulldisk_rcpt.lock");
      const tok = writeOwnerFile(lockPath);
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (!renameFired && src.includes("owner-")) {
              renameFired = true;
              rt.baseFs.rename(src, dst);
              throw makeErrnoError("ENOSPC", "ENOSPC after rename committed", dst);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toBe(true);
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);
      expect(fs.readdirSync(lockPath)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "release-survives-one-wrong-lstat": () => {
    for (const code of ["ENOENT", "ENOTDIR"]) {
      for (let wrong = 1; ; wrong += 1) {
        let calls = 0;
        const rt = createFaultRuntime({
          verifiedLocal: false,
          fsOverrides: (inner) => ({
            lstat(p) {
              if (isHeldOf(p, "x.lock")) {
                calls += 1;
                if (calls === wrong) {
                  throw makeErrnoError(code, "single wrong lstat", p);
                }
              }
              return inner.lstat(p);
            },
          }),
        });
        try {
          const lockPath = path.join(rt.rootDir, "x.lock");
          const token = writeOwnerFile(lockPath);
          expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
          expect(entriesOf(rt.rootDir)).toEqual([]);
        } finally {
          rt.cleanup();
        }
        if (calls < wrong) {
          expect(wrong).toBeGreaterThan(1);
          break;
        }
      }
    }
  },

  "retire-rename-failed-handle-retryable": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const retireRenames: string[] = [];
      let failing = true;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (failing && src.includes("owner-")) {
              retireRenames.push(path.basename(dst));
              throw makeErrnoError("EIO", "Input/output error", src);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      const held = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, ops);
      expect(() => held.releaseSync()).toThrow(expect.objectContaining({ code: "EIO" }));
      expect(retireRenames).toEqual([expect.stringMatching(/^retire-/)]);
      expect(held.released).toBe(false);
      expect(fs.existsSync(path.join(heldOf(lockPath), ownerFilename(held.token)))).toBe(true);
      failing = false;
      expect(held.releaseSync()).toBe(true);
      expect(entriesOf(rt.rootDir)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "eintr-calls-reissued": () => {
    // The phase, the `FsOps` member, and the entry name of the one call that is interrupted.
    const cases: readonly (readonly ["acquire" | "wait" | "release", keyof FsOps, RegExp?])[] = [
      ["acquire", "rename", STAGE_NAME],
      ["acquire", "mkdir", STAGE_NAME],
      ["acquire", "open", OWNER_NAME],
      ["acquire", "write"],
      ["acquire", "fsync"],
      ["release", "rename", OWNER_NAME],
      ["release", "rmdir", /^held$/],
      ["release", "unlink", /^retire-/],
      ["release", "lstat", /^held$/],
      ["release", "lutimes", OWNER_NAME],
      ["wait", "readdir", /^held$/],
      ["wait", "fstat"],
      ["wait", "read"],
    ];
    for (const [phase, name, entry] of cases) {
      const label = `${phase} ${name}`;
      const calls: unknown[][] = [];
      let armed = phase === "acquire";
      let interruptedAt = -1;
      const rt = createFaultRuntime({
        fsOverrides: (inner) => ({
          [name]: (...args: unknown[]): unknown => {
            calls.push(args);
            if (armed && (entry === undefined || entry.test(path.basename(String(args[0]))))) {
              armed = false;
              interruptedAt = calls.length - 1;
              throw makeErrnoError("EINTR", "interrupted system call");
            }
            return (inner[name] as (...args: unknown[]) => unknown)(...args);
          },
        }),
      });
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        const held = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, rt.ops);
        armed ||= phase === "wait";
        expect(() => acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, rt.ops), label).toThrow(
          LockTimeoutError,
        );
        armed ||= phase === "release";
        expect(held.releaseSync(), label).toBe(true);
        expect(interruptedAt, label).toBeGreaterThanOrEqual(0);
        expect(calls[interruptedAt + 1], label).toEqual(calls[interruptedAt]);
        expect(rt.clock.sleeps, label).toEqual([]);
        expect(entriesOf(rt.rootDir), label).toEqual([]);
      } finally {
        rt.cleanup();
      }
    }
  },

  "eintr-publish-rename-applied": () => {
    const errors: string[] = [];
    const stages: string[] = [];
    const rt = createFaultRuntime({
      fsOverrides: (inner) => ({
        ...applyThenInterrupt(STAGE_NAME, errors)(inner),
        mkdir(p, mode, recursive) {
          inner.mkdir(p, mode, recursive);
          if (path.basename(p).startsWith("stage-")) {
            stages.push(path.basename(p));
          }
        },
      }),
    });
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const held = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, rt.ops);
      expect(errors).toEqual(["EINTR", "ENOENT"]);
      expect(stages).toEqual([`stage-${held.token}`]);
      expect(fs.readdirSync(heldOf(lockPath))).toEqual([ownerFilename(held.token)]);
      expect(held.releaseSync()).toBe(true);
      expect(entriesOf(rt.rootDir)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "eintr-retire-rename-applied": () => {
    const errors: string[] = [];
    const rt = createFaultRuntime({ fsOverrides: applyThenInterrupt(OWNER_NAME, errors) });
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const held = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, rt.ops);
      expect(held.releaseSync()).toBe(true);
      expect(errors).toEqual(["EINTR", "ENOENT"]);
      expect(entriesOf(rt.rootDir)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "eintr-close-issued-once": () => {
    const openFds = new Set<number>();
    let closes = 0;
    const rt = createFaultRuntime({
      fsOverrides: (inner) => ({
        open(p, flags, mode) {
          const fd = inner.open(p, flags, mode);
          openFds.add(fd);
          return fd;
        },
        close(fd) {
          closes += 1;
          if (!openFds.delete(fd)) {
            throw makeErrnoError("EBADF", "descriptor closed twice");
          }
          inner.close(fd);
          throw makeErrnoError("EINTR", "interrupted system call");
        },
      }),
    });
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const held = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0 }, rt.ops);
      expect(closes).toBeGreaterThan(0);
      expect(held.releaseSync()).toBe(true);
      expect(openFds.size).toBe(0);
      expect(entriesOf(rt.rootDir)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  },

  "release-skips-successor-read-and-damaged-own-read": () => {
    // 1. Sole successor (healthy and corrupt): release(T1) returns false with 0 record opens.
    for (const corrupt of [false, true]) {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, `succ_${String(corrupt)}.lock`);
        const tok2 = writeOwnerFile(lockPath);
        if (corrupt) {
          fs.writeFileSync(path.join(heldOf(lockPath), ownerFilename(tok2)), "{corrupt");
        }
        const tok1 = "20261219T143012Z-111111-aaaaaaaaaaaa";
        let ownerOpens = 0;
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            open(p: string, flags: number, mode?: number) {
              if (p.startsWith(heldOf(lockPath) + path.sep)) {
                ownerOpens += 1;
              }
              return rt.baseFs.open(p, flags, mode);
            },
          },
        };
        expect(releaseXflockSyncWithOps(lockPath, { token: tok1 }, ops)).toBe(false);
        expect(ownerOpens).toBe(0);
        expect(releaseXflockSyncWithOps(lockPath, { token: tok2 }, rt.ops)).toBe(true);
      } finally {
        rt.cleanup();
      }
    }

    // 2. Damaged own record + transient EINVAL / ENOENT on first retire rename.
    for (const code of ["EINVAL", "ENOENT"] as const) {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, `damaged_${code}.lock`);
        const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
        const ownerPath = path.join(heldOf(lockPath), ownerFilename(lease.token));
        fs.writeFileSync(ownerPath, "{corrupt");
        let failedOnce = false;
        let ownerOpens = 0;
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            open(p: string, flags: number, mode?: number) {
              if (p === ownerPath) {
                ownerOpens += 1;
              }
              return rt.baseFs.open(p, flags, mode);
            },
            rename(src: string, dst: string) {
              if (src === ownerPath && !failedOnce) {
                failedOnce = true;
                throw makeErrnoError(code, `transient ${code}`, src);
              }
              rt.baseFs.rename(src, dst);
            },
          },
        };
        expect(releaseXflockSyncWithOps(lockPath, { token: lease.token }, ops)).toBe(true);
        expect(failedOnce).toBe(true);
        expect(ownerOpens).toBe(0);
        expect(fs.existsSync(heldOf(lockPath))).toBe(false);
      } finally {
        rt.cleanup();
      }
    }

    // 3. Planted symlink at own owner-<T1>.json fails closed per XF-PUB-03.
    const rtSym = createFaultRuntime();
    try {
      const lockPath = path.join(rtSym.rootDir, "sym_own.lock");
      const tok = writeOwnerFile(lockPath);
      const ownerPath = path.join(heldOf(lockPath), ownerFilename(tok));
      const ops = {
        ...rtSym.ops,
        fs: {
          ...rtSym.ops.fs,
          lstat(p: string) {
            const st = rtSym.baseFs.lstat(p);
            if (p === ownerPath) {
              return patchStat(st, { isSymbolicLink: true, isFile: false });
            }
            return st;
          },
        },
      };
      expect(() => releaseXflockSyncWithOps(lockPath, { token: tok }, ops)).toThrow(/unreadable/);
    } finally {
      rtSym.cleanup();
    }
  },

  "unsettled-tokens-rollback-checks-lstat-with-foreign-sibling": () => {
    for (const mode of ["foreign_sibling", "listdir_eio"] as const) {
      const rt = createFaultRuntime({ verifiedLocal: false });
      try {
        const lockPath = path.join(rt.rootDir, `unset_${mode}.lock`);
        let renameCount = 0;
        let readdirCalls = 0;
        const ops = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            rename(src: string, dst: string) {
              if (dst === heldOf(lockPath)) {
                renameCount += 1;
                if (renameCount === 1) {
                  rt.baseFs.rename(src, dst);
                  if (mode === "foreign_sibling") {
                    fs.writeFileSync(path.join(heldOf(lockPath), "junk.txt"), "foreign");
                  }
                  throw makeErrnoError("ENOENT", "lost reply T1", src);
                }
                if (renameCount === 2) {
                  fs.rmSync(src, { recursive: true, force: true });
                  throw makeErrnoError("ENOENT", "vanished stage T2", src);
                }
                throw makeErrnoError("ENOSPC", "no space for stage 3", dst);
              }
              rt.baseFs.rename(src, dst);
            },
            lstat(p: string) {
              if (renameCount === 1 && p === heldOf(lockPath)) {
                throw makeErrnoError("ENOENT", "stale negative cache after T1", p);
              }
              return rt.baseFs.lstat(p);
            },
            readdir(p: string) {
              if (p === heldOf(lockPath)) {
                readdirCalls += 1;
                if (mode === "listdir_eio") {
                  throw makeErrnoError("EIO", "readdir EIO", p);
                }
              }
              return rt.baseFs.readdir(p);
            },
          },
        };
        const err = thrownBy(() =>
          acquireXflockSyncWithOps(lockPath, { timeoutMs: 1000, fsync: false }, ops),
        );
        expect(getErrnoCode(err)).toBe("ENOSPC");
        expect(renameCount).toBe(3);
        expect(String(err)).not.toContain("may still hold");
        const leftover = "unexpected foreign entries remain: 'junk.txt'";
        expect(String(err).includes(leftover)).toBe(mode === "foreign_sibling");
        if (mode === "foreign_sibling") {
          expect(fs.readdirSync(heldOf(lockPath))).toEqual(["junk.txt"]);
        } else {
          expect(readdirCalls).toBe(0);
          expect(fs.existsSync(heldOf(lockPath))).toBe(false);
        }
      } finally {
        rt.cleanup();
      }
    }
  },

  "release-lock-lstat-eio-propagates-and-retries": () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "lstateio.lock");
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
      let failLstat = true;
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat(p: string) {
            if (failLstat && p === heldOf(lockPath)) {
              throw makeErrnoError("EIO", "transient lstat EIO", p);
            }
            return rt.baseFs.lstat(p);
          },
        },
      };
      expect(() => releaseXflockSyncWithOps(lockPath, { token: lease.token }, ops)).toThrow(
        /transient lstat EIO/,
      );
      failLstat = false;
      expect(fs.existsSync(path.join(heldOf(lockPath), ownerFilename(lease.token)))).toBe(true);
      expect(releaseXflockSyncWithOps(lockPath, { token: lease.token }, ops)).toBe(true);
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);
    } finally {
      rt.cleanup();
    }
  },

  "restage-adopted-unsettled-token-rolls-back-on-finish-abort": async () => {
    // 1. Sync: error inside finishAcquisitionGen's touchDirNofollow(lock) after restage adopts T1.
    const rtSync = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rtSync.rootDir, "restage_adopt_sync.lock");
      let renameCount = 0;
      let estaleOwner: string | undefined;
      let armed = false;
      let abortFired = false;
      const ops: RuntimeOps = {
        ...rtSync.ops,
        fs: {
          ...rtSync.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lockPath)) {
              renameCount += 1;
              if (renameCount === 1) {
                rtSync.baseFs.rename(src, dst);
                return;
              }
              if (renameCount === 2) {
                fs.rmSync(src, { recursive: true, force: true });
                rtSync.clock.advance(2_000);
                throw makeErrnoError("ENOENT", "vanished stage T2", src);
              }
            }
            rtSync.baseFs.rename(src, dst);
          },
          readdir(p: string) {
            if (p === heldOf(lockPath) && renameCount === 2) {
              armed = true;
            }
            return rtSync.baseFs.readdir(p);
          },
          lutimes(p: string, a: number, m: number) {
            if (path.dirname(p) === heldOf(lockPath) && estaleOwner === undefined) {
              estaleOwner = path.basename(p);
              throw makeErrnoError("ESTALE", "stale record handle", p);
            }
            if (p === heldOf(lockPath) && armed) {
              armed = false;
              abortFired = true;
              throw new Error("SimulatedFinishAbort");
            }
            rtSync.baseFs.lutimes(p, a, m);
          },
        },
      };
      const err = thrownBy(() =>
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 1_000, fsync: false }, ops),
      );
      expect(String(err)).toMatch(/SimulatedFinishAbort/);
      expect(String(err)).not.toContain(MAY_HOLD_NOTE);
      expect(renameCount).toBe(2);
      expect(estaleOwner).toMatch(OWNER_FILE_RE);
      expect(abortFired).toBe(true);
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);
      expect(entriesOf(rtSync.rootDir)).toEqual([]);
    } finally {
      rtSync.cleanup();
    }

    // 2. Async: AbortSignal aborts inside maybePruneExpiredEntriesGen after restage adopts T1.
    const rtAsync = createFaultRuntime({
      platform: "win32",
      pidns: null,
      timens: null,
      verifiedLocal: false,
    });
    try {
      const lockPath = path.join(rtAsync.rootDir, "restage_adopt_async.lock");
      fs.mkdirSync(lockPath, { recursive: true });
      const expiredName = `retire-${newLockToken()}.json`;
      const expiredPath = path.join(lockPath, expiredName);
      fs.writeFileSync(expiredPath, "");
      const oldS = rtAsync.clock.nowMs() / 1000.0 - 7_200;
      fs.utimesSync(expiredPath, oldS, oldS);

      const ctrl = new AbortController();
      const reason = new Error("FinishPruneAborted");
      let renameCount = 0;
      let estaleOwner: string | undefined;
      let pruneAbortFired = false;
      const ops: RuntimeOps = {
        ...rtAsync.ops,
        fs: {
          ...rtAsync.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lockPath)) {
              renameCount += 1;
              if (renameCount === 1) {
                rtAsync.baseFs.rename(src, dst);
                return;
              }
              if (renameCount === 2) {
                fs.rmSync(src, { recursive: true, force: true });
                rtAsync.clock.advance(2_000);
                throw makeErrnoError("ENOENT", "vanished stage T2", src);
              }
            }
            rtAsync.baseFs.rename(src, dst);
          },
          lutimes(p: string, a: number, m: number) {
            if (path.dirname(p) === heldOf(lockPath) && estaleOwner === undefined) {
              estaleOwner = path.basename(p);
              throw makeErrnoError("ESTALE", "stale record handle", p);
            }
            rtAsync.baseFs.lutimes(p, a, m);
          },
          unlink(p: string) {
            if (p === expiredPath && !pruneAbortFired) {
              pruneAbortFired = true;
              ctrl.abort(reason);
              throw makeErrnoError("EACCES", "win32 sharing violation during prune", p);
            }
            rtAsync.baseFs.unlink(p);
          },
        },
      };
      let caught: unknown;
      try {
        await acquireXflockWithOps(
          lockPath,
          { timeoutMs: 1_000, fsync: false, signal: ctrl.signal },
          ops,
        );
      } catch (e) {
        caught = e;
      }
      expect(caught).toBe(reason);
      expect(renameCount).toBe(2);
      expect(estaleOwner).toMatch(OWNER_FILE_RE);
      expect(pruneAbortFired).toBe(true);
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);
      expect(fs.readdirSync(lockPath)).toEqual([expiredName]);
    } finally {
      rtAsync.cleanup();
    }
  },

  "unsettled-tokens-rollback-skips-inspect-when-lstat-confirms-absent": () => {
    // (a) Non-SMB foreign/corrupt <lock> (junk.txt) with unsettled T1: zero readdir, no false note.
    const rtA = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rtA.rootDir, "foreign_unsettled.lock");
      let renameCount = 0;
      let readdirCalls = 0;
      const ops: RuntimeOps = {
        ...rtA.ops,
        fs: {
          ...rtA.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lockPath)) {
              renameCount += 1;
              if (renameCount === 1) {
                fs.rmSync(src, { recursive: true, force: true });
                fs.mkdirSync(heldOf(lockPath), { recursive: true });
                fs.writeFileSync(path.join(heldOf(lockPath), "junk.txt"), "foreign");
                throw makeErrnoError("ENOENT", "vanished stage T1", src);
              }
              throw makeErrnoError("ENOSPC", "no space for stage 2", dst);
            }
            rtA.baseFs.rename(src, dst);
          },
          readdir(p: string) {
            if (p === heldOf(lockPath)) {
              readdirCalls += 1;
            }
            return rtA.baseFs.readdir(p);
          },
        },
      };
      const err = thrownBy(() =>
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 1_000, fsync: false }, ops),
      );
      expect(getErrnoCode(err)).toBe("ENOSPC");
      expect(renameCount).toBe(2);
      expect(readdirCalls).toBe(0);
      expect(String(err)).not.toContain(MAY_HOLD_NOTE);
      expect(fs.readdirSync(heldOf(lockPath))).toEqual(["junk.txt"]);
    } finally {
      rtA.cleanup();
    }

    // (b1) Linux SMB regular file at <lock> after expired deadline: settles once (~2 s, not 6 s),
    // zero readdir, no false note.
    const rtB1 = createFaultRuntime({ linuxSmb: true, verifiedLocal: false });
    try {
      const lockPath = path.join(rtB1.rootDir, "smb_file_unsettled.lock");
      let readdirCalls = 0;
      const ops: RuntimeOps = {
        ...rtB1.ops,
        fs: {
          ...rtB1.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lockPath)) {
              fs.rmSync(src, { recursive: true, force: true });
              fs.writeFileSync(heldOf(lockPath), "not a dir");
              rtB1.clock.advance(2_000);
              throw makeErrnoError("ENOENT", "vanished stage T1", src);
            }
            rtB1.baseFs.rename(src, dst);
          },
          readdir(p: string) {
            if (p === heldOf(lockPath)) {
              readdirCalls += 1;
            }
            return rtB1.baseFs.readdir(p);
          },
        },
      };
      const err = thrownBy(() =>
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 1_000, fsync: false }, ops),
      );
      expect(err).toBeInstanceOf(LockTimeoutError);
      expect(readdirCalls).toBe(0);
      expect(String(err)).not.toContain(MAY_HOLD_NOTE);
      const totalSleptMs = rtB1.clock.sleeps.reduce((a, b) => a + b, 0);
      expect(totalSleptMs).toBeGreaterThanOrEqual(1_500);
      expect(totalSleptMs).toBeLessThan(3_000);
      expect(fs.lstatSync(heldOf(lockPath)).isFile()).toBe(true);
    } finally {
      rtB1.cleanup();
    }

    // (b2) Linux SMB transient cached non-dir hiding committed T1 after expired deadline:
    // fallback resolves once cache clears and retires T1 cleanly without listing <lock>.
    const rtB2 = createFaultRuntime({ linuxSmb: true, verifiedLocal: false });
    try {
      const lockPath = path.join(rtB2.rootDir, "smb_cached_nondir.lock");
      const dummyFile = path.join(rtB2.rootDir, "smb_dummy_regular.txt");
      fs.writeFileSync(dummyFile, "dummy");
      const dummySt = rtB2.baseFs.lstat(dummyFile);
      let spoofUntilMs: number | null = null;
      let readdirCalls = 0;
      const ops: RuntimeOps = {
        ...rtB2.ops,
        fs: {
          ...rtB2.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lockPath)) {
              rtB2.baseFs.rename(src, dst);
              rtB2.clock.advance(2_000);
              spoofUntilMs = rtB2.clock.monotonicMs() + 500;
              throw makeErrnoError("ENOENT", "lost reply T1 under cached non-dir", src);
            }
            rtB2.baseFs.rename(src, dst);
          },
          lstat(p: string) {
            if (
              p === heldOf(lockPath) &&
              spoofUntilMs !== null &&
              rtB2.clock.monotonicMs() < spoofUntilMs
            ) {
              return dummySt;
            }
            return rtB2.baseFs.lstat(p);
          },
          readdir(p: string) {
            if (p === heldOf(lockPath)) {
              readdirCalls += 1;
            }
            return rtB2.baseFs.readdir(p);
          },
        },
      };
      const err = thrownBy(() =>
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 1_000, fsync: false }, ops),
      );
      expect(err).toBeInstanceOf(LockTimeoutError);
      expect(readdirCalls).toBe(0);
      expect(String(err)).not.toContain(MAY_HOLD_NOTE);
      expect(fs.existsSync(heldOf(lockPath))).toBe(false);
    } finally {
      rtB2.cleanup();
    }

    // (c) Non-SMB healthy successor T2 with unsettled T1: zero readdir and zero open of owner-T2.
    const rtC = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rtC.rootDir, "successor_unsettled.lock");
      const lease2 = acquireXflockSyncWithOps(lockPath, { timeoutMs: 100, fsync: false }, rtC.ops);
      const ownerT2 = path.join(heldOf(lockPath), ownerFilename(lease2.token));
      let renameCount = 0;
      let readdirCalls = 0;
      let openCalls = 0;
      const ops: RuntimeOps = {
        ...rtC.ops,
        fs: {
          ...rtC.ops.fs,
          rename(src: string, dst: string) {
            if (dst === heldOf(lockPath)) {
              renameCount += 1;
              if (renameCount === 1) {
                fs.rmSync(src, { recursive: true, force: true });
                throw makeErrnoError("ENOENT", "vanished stage T1", src);
              }
              throw makeErrnoError("ENOSPC", "no space for stage 2", dst);
            }
            rtC.baseFs.rename(src, dst);
          },
          readdir(p: string) {
            if (p === heldOf(lockPath)) {
              readdirCalls += 1;
            }
            return rtC.baseFs.readdir(p);
          },
          open(p: string, flags: number, mode?: number) {
            if (p === ownerT2) {
              openCalls += 1;
            }
            return rtC.baseFs.open(p, flags, mode);
          },
        },
      };
      const err = thrownBy(() =>
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 1_000, fsync: false }, ops),
      );
      expect(getErrnoCode(err)).toBe("ENOSPC");
      expect(renameCount).toBe(2);
      expect(readdirCalls).toBe(0);
      expect(openCalls).toBe(0);
      expect(String(err)).not.toContain(MAY_HOLD_NOTE);
      expect(lease2.releaseSync()).toBe(true);
      expect(entriesOf(rtC.rootDir)).toEqual([]);
    } finally {
      rtC.cleanup();
    }
  },
};

export { inspectLockPathGen };
