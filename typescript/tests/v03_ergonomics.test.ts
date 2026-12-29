import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

import {
  createDefaultFsOps,
  defaultRuntimeOps,
  makeErrnoError,
  type RuntimeOps,
} from "../src/fs.js";
import {
  type LockInfo,
  LockLostError,
  LockTimeoutError,
  acquireXflock,
  acquireXflockSync,
  releaseXflockSync,
  withXflock,
  withXflockSync,
} from "../src/index.js";
import {
  acquireXflockSyncWithOps,
  acquireXflockWithOps,
  pruneExpiredSidecarsSync,
} from "../src/locking.js";
import { newLockToken, serializeOwnerRecord } from "../src/protocol.js";

const TS_ROOT = path.resolve(import.meta.dirname, "..");
const tempDirs: string[] = [];

function makeLocalLinuxFs(baseFs: RuntimeOps["fs"]): RuntimeOps["fs"] {
  return {
    ...baseFs,
    platform: "linux",
    statfsMagic: () => 0xef53, // EXT4_SUPER_MAGIC
    readFileBytes(p: string): Uint8Array {
      if (p.startsWith("/proc/self/fdinfo/")) {
        return Buffer.from("mnt_id:\t42\n", "utf8");
      }
      if (p === "/proc/self/mountinfo") {
        return Buffer.from("42 1 8:1 / / rw - ext4 /dev/sda1 rw\n", "utf8");
      }
      return baseFs.readFileBytes(p);
    },
  };
}

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xflock-v03-ergo-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("v0.3.0 Issue #38 ergonomics", () => {
  it("assertOwned / assertOwnedSync and isAcquiringProcess verify live ownership and catch rename/release", async () => {
    const dir = makeTempDir();
    const lockPath = path.join(dir, "fence.lock");

    const lease = await acquireXflock(lockPath, { fsync: false });
    expect(lease.isAcquiringProcess()).toBe(true);
    await lease.assertOwned();
    lease.assertOwnedSync();

    // Retire-rename without unlink: must fail with LockLostError!
    const ownerPath = path.join(lockPath, "held", `owner-${lease.token}.json`);
    const retiredPath = path.join(lockPath, `retire-${newLockToken()}.json`);
    fs.renameSync(ownerPath, retiredPath);
    await expect(lease.assertOwned()).rejects.toThrow(LockLostError);
    expect(() => {
      lease.assertOwnedSync();
    }).toThrow(LockLostError);

    // Move back and release cleanly.
    fs.renameSync(retiredPath, ownerPath);
    await lease.assertOwned();
    expect(await lease.release()).toBe(true);

    // Released handle throws LockLostError.
    await expect(lease.assertOwned()).rejects.toThrow(LockLostError);
    expect(() => {
      lease.assertOwnedSync();
    }).toThrow(LockLostError);

    // Externally released lock throws LockLostError.
    const lease2 = acquireXflockSync(lockPath, { fsync: false });
    expect(releaseXflockSync(lockPath, { token: lease2.token })).toBe(true);
    expect(() => {
      lease2.assertOwnedSync();
    }).toThrow(LockLostError);
  });

  it("assertOwnedSync rejects FIFO, symlink, wrong pid, ESTALE, and respects Linux SMB XF-INS-05", () => {
    const dir = makeTempDir();
    const lockPath = path.join(dir, "edge_fence.lock");

    if (process.platform !== "win32") {
      // 1. FIFO planted at owner-<token>.json must NOT block and must throw LockLostError.
      const leaseFifo = acquireXflockSync(lockPath, { fsync: false });
      const ownerPath = path.join(lockPath, "held", `owner-${leaseFifo.token}.json`);
      fs.unlinkSync(ownerPath);
      execFileSync("mkfifo", [ownerPath]);
      expect(() => {
        leaseFifo.assertOwnedSync();
      }).toThrow(LockLostError);
      fs.unlinkSync(ownerPath);
      fs.rmdirSync(path.join(lockPath, "held"));

      // 2. Symlink at owner-<token>.json throws LockLostError.
      const leaseSym = acquireXflockSync(lockPath, { fsync: false });
      const ownerSym = path.join(lockPath, "held", `owner-${leaseSym.token}.json`);
      const target = path.join(dir, "target.json");
      fs.writeFileSync(target, "{}");
      fs.unlinkSync(ownerSym);
      fs.symlinkSync(target, ownerSym);
      expect(() => {
        leaseSym.assertOwnedSync();
      }).toThrow(LockLostError);
      fs.unlinkSync(ownerSym);
      fs.rmdirSync(path.join(lockPath, "held"));
    }

    // 3. Simulated wrong PID (fork/child) -> isAcquiringProcess() false, assertOwnedSync throws LockLostError.
    let fakePid = process.pid;
    const baseFs = createDefaultFsOps();
    const pidOps: RuntimeOps = {
      fs: {
        ...baseFs,
        getPid() {
          return fakePid;
        },
      },
      clock: defaultRuntimeOps.clock,
    };
    const pidLock = path.join(dir, "pid.lock");
    const pidLease = acquireXflockSyncWithOps(pidLock, { fsync: false }, pidOps);
    expect(pidLease.isAcquiringProcess()).toBe(true);
    fakePid = process.pid + 1;
    expect(pidLease.isAcquiringProcess()).toBe(false);
    expect(() => {
      pidLease.assertOwnedSync();
    }).toThrow(LockLostError);
    fakePid = process.pid;
    expect(pidLease.releaseSync()).toBe(true);

    // 4. Simulated ESTALE on futimes -> LockLostError; EIO -> rethrows EIO.
    let injectCode: string | null = null;
    const faultOps: RuntimeOps = {
      fs: {
        ...baseFs,
        futimes(fd: number, a: number, m: number) {
          if (injectCode !== null) {
            throw makeErrnoError(injectCode, `injected ${injectCode}`);
          }
          baseFs.futimes?.(fd, a, m);
        },
        utimes(p: string, a: number, m: number) {
          if (injectCode !== null) {
            throw makeErrnoError(injectCode, `injected ${injectCode}`);
          }
          baseFs.utimes(p, a, m);
        },
      },
      clock: defaultRuntimeOps.clock,
    };
    const faultLock = path.join(dir, "fault.lock");
    const faultLease = acquireXflockSyncWithOps(faultLock, { fsync: false }, faultOps);
    injectCode = "ESTALE";
    expect(() => {
      faultLease.assertOwnedSync();
    }).toThrow(LockLostError);
    injectCode = "EIO";
    expect(() => {
      faultLease.assertOwnedSync();
    }).toThrow(/injected EIO/);
    injectCode = null;
    expect(faultLease.releaseSync()).toBe(true);

    // 5. Simulated Linux SMB: assertOwnedSync does NOT open owner file (XF-INS-05).
    const smbLock = path.join(dir, "smb.lock");
    let openedOwner = false;
    const smbOps: RuntimeOps = {
      fs: {
        ...baseFs,
        platform: "linux",
        statfsMagic() {
          return 0xfe534d42; // SMB2_SUPER_MAGIC
        },
        open(p: string, flags: number, mode?: number) {
          if (p.includes(`${path.sep}held${path.sep}owner-`)) {
            openedOwner = true;
          }
          return baseFs.open(p, flags, mode);
        },
      },
      clock: defaultRuntimeOps.clock,
    };
    const smbLease = acquireXflockSyncWithOps(smbLock, { fsync: false }, smbOps);
    smbLease.assertOwnedSync();
    expect(openedOwner).toBe(false);
    expect(smbLease.releaseSync()).toBe(true);
  });

  it("private: true creates 0700 dirs and 0600 files without chmodding pre-existing parents", () => {
    if (process.platform === "win32") {
      return;
    }
    const dir = makeTempDir();
    const existing = path.join(dir, "existing");
    fs.mkdirSync(existing, { mode: 0o755 });
    fs.chmodSync(existing, 0o755);

    const lockPath = path.join(existing, "new_a", "new_b", "secret.lock");
    const prevUmask = process.umask(0o022);
    try {
      withXflockSync(lockPath, { makeParents: true, private: true, fsync: false }, (lease) => {
        const mode = (p: string): number => fs.lstatSync(p).mode & 0o777;
        expect(mode(existing)).toBe(0o755);
        expect(mode(path.join(existing, "new_a"))).toBe(0o700);
        expect(mode(path.join(existing, "new_a", "new_b"))).toBe(0o700);
        expect(mode(lockPath)).toBe(0o700);
        expect(mode(path.join(lockPath, "held"))).toBe(0o700);
        expect(mode(path.join(lockPath, ".xflock-f02"))).toBe(0o600);
        expect(mode(path.join(lockPath, "held", `owner-${lease.token}.json`))).toBe(0o600);
      });
    } finally {
      process.umask(prevUmask);
    }
  });

  it("LockTimeoutError exposes holderOwner and onContention fires at most once", async () => {
    const dir = makeTempDir();
    const lockPath = path.join(dir, "contention.lock");

    // Non-function onContention throws TypeError before touching disk.
    expect(() =>
      acquireXflockSync(path.join(dir, "untouched.lock"), {
        timeoutMs: 0,
        onContention: 42 as unknown as (info: LockInfo) => void,
      }),
    ).toThrow(TypeError);
    expect(fs.existsSync(path.join(dir, "untouched.lock"))).toBe(false);

    const holder = await acquireXflock(lockPath, { fsync: false });

    // Try-lock timeout exposes holderOwner and does NOT call onContention.
    const seenTry: LockInfo[] = [];
    try {
      await acquireXflock(lockPath, {
        timeoutMs: 0,
        fsync: false,
        onContention: (info) => seenTry.push(info),
      });
      expect.unreachable("should have timed out");
    } catch (err) {
      expect(err).toBeInstanceOf(LockTimeoutError);
      const te = err as LockTimeoutError;
      expect(te.holderToken).toBe(holder.token);
      expect(te.holderOwner).not.toBeNull();
      expect(te.holderOwner?.format).toBe("f02");
      expect(te.holderOwner?.token).toBe(holder.token);
      expect(te.holderOwner?.pid).toBe(process.pid);
    }
    expect(seenTry).toEqual([]);

    // Callback throwing cleans up stage dir cleanly.
    await expect(
      acquireXflock(lockPath, {
        timeoutMs: 1000,
        pollIntervalMs: 10,
        fsync: false,
        onContention: () => {
          throw new Error("callback abort");
        },
      }),
    ).rejects.toThrow("callback abort");
    expect(fs.readdirSync(lockPath).filter((n) => n.startsWith("stage-"))).toEqual([]);

    // Callback aborting signal cancels immediately without sleeping.
    const controller = new AbortController();
    const seenAbort: LockInfo[] = [];
    const started = performance.now();
    await expect(
      acquireXflock(lockPath, {
        timeoutMs: 10_000,
        pollIntervalMs: 5_000,
        fsync: false,
        signal: controller.signal,
        onContention: (info) => {
          seenAbort.push(info);
          controller.abort(new Error("stopped in callback"));
        },
      }),
    ).rejects.toThrow("stopped in callback");
    expect(performance.now() - started).toBeLessThan(1000);
    expect(seenAbort).toHaveLength(1);
    expect(seenAbort[0]?.status).toBe("locked");
    expect(seenAbort[0]?.token).toBe(holder.token);

    // Waiting with timeoutMs: null fires onContention once and succeeds after release.
    const seenWait: LockInfo[] = [];
    setTimeout(() => {
      void holder.release();
    }, 60);
    await withXflock(
      lockPath,
      {
        timeoutMs: null,
        pollIntervalMs: 10,
        fsync: false,
        onContention: (info) => seenWait.push(info),
      },
      async (lease) => {
        await lease.assertOwned();
      },
    );
    expect(seenWait).toHaveLength(1);
    expect(seenWait[0]?.token).toBe(holder.token);

    // Non-finite timeoutMs still throws RangeError.
    expect(() => acquireXflockSync(lockPath, { timeoutMs: Infinity })).toThrow(RangeError);
    expect(() => acquireXflockSync(lockPath, { timeoutMs: Number.NaN })).toThrow(RangeError);
    expect(() => acquireXflockSync(lockPath, { timeoutMs: -1 })).toThrow(RangeError);
  });

  it("assertOwnedSync handles Windows, inode mismatch, EOPNOTSUPP, container replaced, and contentionLockInfo variants", () => {
    const dir = makeTempDir();
    const baseFs = createDefaultFsOps();

    // 1. Windows-platform path (utimes + lstat non-regular/missing).
    const winLock = path.join(dir, "win_fence.lock");
    const winOps: RuntimeOps = {
      fs: { ...baseFs, platform: "win32" },
      clock: defaultRuntimeOps.clock,
    };
    const winLease = acquireXflockSyncWithOps(winLock, { fsync: false }, winOps);
    winLease.assertOwnedSync();
    const winOwner = path.join(winLock, "held", `owner-${winLease.token}.json`);
    fs.unlinkSync(winOwner);
    expect(() => {
      winLease.assertOwnedSync();
    }).toThrow(LockLostError);
    fs.mkdirSync(winOwner);
    expect(() => {
      winLease.assertOwnedSync();
    }).toThrow(LockLostError);
    fs.rmdirSync(winOwner);
    fs.rmdirSync(path.join(winLock, "held"));

    // 2. POSIX-only: EOPNOTSUPP on futimes (allowed ONLY on verified local FS per A4; fails
    //    closed on remote/NFS mounts) and inode swap between fstat(fd) and lstat(ownerPath).
    if (process.platform !== "win32") {
      const swapLock = path.join(dir, "swap.lock");
      let fakeInoDelta = 0n;
      let unsupportedTouch = false;
      let simulateRemoteNfs = false;
      const localLinuxFs = makeLocalLinuxFs(baseFs);
      const swapOps: RuntimeOps = {
        fs: {
          ...localLinuxFs,
          statfsMagic: (p: string) => (simulateRemoteNfs ? 0x6969 : localLinuxFs.statfsMagic(p)),
          futimes(fd: number, a: number, m: number) {
            if (unsupportedTouch) {
              throw makeErrnoError("EOPNOTSUPP", "not supported");
            }
            baseFs.futimes?.(fd, a, m);
          },
          lstat(p: string) {
            const st = baseFs.lstat(p);
            if (fakeInoDelta !== 0n && p.includes(`${path.sep}held${path.sep}owner-`)) {
              return { ...st, ino: (st.ino ?? 1n) + fakeInoDelta };
            }
            return st;
          },
        },
        clock: defaultRuntimeOps.clock,
      };
      const swapLease = acquireXflockSyncWithOps(swapLock, { fsync: false }, swapOps);
      unsupportedTouch = true;
      swapLease.assertOwnedSync();
      // A4: on a remote mount (NFS), EOPNOTSUPP on futimes must propagate instead of succeeding.
      simulateRemoteNfs = true;
      expect(() => {
        swapLease.assertOwnedSync();
      }).toThrow(/not supported/);
      simulateRemoteNfs = false;
      unsupportedTouch = false;
      fakeInoDelta = 99n;
      expect(() => {
        swapLease.assertOwnedSync();
      }).toThrow(LockLostError);
      fakeInoDelta = 0n;
      expect(swapLease.releaseSync()).toBe(true);
    }

    // Container replaced by a regular file -> LockLostError.
    const fileLock = path.join(dir, "replaced.lock");
    const fileLease = acquireXflockSync(fileLock, { fsync: false });
    fs.rmSync(fileLock, { recursive: true, force: true });
    fs.writeFileSync(fileLock, "not a dir");
    expect(() => {
      fileLease.assertOwnedSync();
    }).toThrow(LockLostError);

    // 3. onContention snapshots for unlisted (Linux SMB), unsupported_format, unreadable_record, and not_a_lock.
    //    Use a deterministic clock that advances past timeoutMs inside onContention so slow CI
    //    subprocesses (macOS ioreg / Windows reg.exe) never expire timeoutMs before the first poll.
    let cbNowMono = 1000;
    const cbClock = {
      ...defaultRuntimeOps.clock,
      monotonicMs: () => cbNowMono,
    };
    const smbLock = path.join(dir, "smb_cb.lock");
    const smbOps: RuntimeOps = {
      fs: { ...baseFs, platform: "linux", statfsMagic: () => 0xfe534d42 },
      clock: cbClock,
    };
    const smbHolder = acquireXflockSyncWithOps(smbLock, { fsync: false }, smbOps);
    const smbSeen: LockInfo[] = [];
    expect(() =>
      acquireXflockSyncWithOps(
        smbLock,
        {
          timeoutMs: 5000,
          pollIntervalMs: 10,
          fsync: false,
          onContention: (i) => {
            smbSeen.push(i);
            cbNowMono += 10_000;
          },
        },
        smbOps,
      ),
    ).toThrow(LockTimeoutError);
    expect(smbSeen[0]?.status).toBe("unlisted");
    expect(smbHolder.releaseSync()).toBe(true);

    const cbOps: RuntimeOps = { fs: baseFs, clock: cbClock };
    for (const [name, setup, expectedReason] of [
      [
        "f99.lock",
        (held: string, tok: string) => {
          fs.writeFileSync(
            path.join(held, `owner-${tok}.json`),
            `{"xflock":"f99","token":"${tok}","pid":1}\n`,
          );
        },
        "unsupported_format",
      ],
      [
        "corrupt.lock",
        (held: string, tok: string) => {
          fs.writeFileSync(path.join(held, `owner-${tok}.json`), "bad");
        },
        "unreadable_record",
      ],
      [
        "foreign.lock",
        (held: string) => {
          fs.writeFileSync(path.join(held, "junk.txt"), "x");
        },
        "not_a_lock",
      ],
    ] as const) {
      const lp = path.join(dir, name);
      fs.mkdirSync(path.join(lp, "held"), { recursive: true });
      fs.writeFileSync(path.join(lp, ".xflock-f02"), "");
      setup(path.join(lp, "held"), newLockToken());
      const seen: LockInfo[] = [];
      expect(() =>
        acquireXflockSyncWithOps(
          lp,
          {
            timeoutMs: 5000,
            pollIntervalMs: 10,
            fsync: false,
            onContention: (i) => {
              seen.push(i);
              cbNowMono += 10_000;
            },
          },
          cbOps,
        ),
      ).toThrow(LockTimeoutError);
      expect(seen[0]?.status).toBe("invalid");
      expect(seen[0]?.invalidReason).toBe(expectedReason);
    }
  });

  it("handles adversarial review edge cases: 0o555 held, cross-user 0o700 held, non-owner EPERM, AF_UNIX socket, SMB ENOTDIR, dead reclaim onContention, slow callback, and private edge cases", async () => {
    const dir = makeTempDir();
    const baseFs = createDefaultFsOps();

    if (process.platform !== "win32") {
      // 1. Read-only `<lock>/held` (0o555, simulating multi-user 0o755 takeover):
      //    live succeeds; missing owner throws LockLostError (never EACCES/EPERM).
      const roLock = path.join(dir, "ro_held.lock");
      const roLease = acquireXflockSync(roLock, { fsync: false });
      const roHeld = path.join(roLock, "held");
      const roOwner = path.join(roHeld, `owner-${roLease.token}.json`);
      fs.chmodSync(roHeld, 0o555);
      try {
        roLease.assertOwnedSync();
        fs.chmodSync(roHeld, 0o755);
        fs.unlinkSync(roOwner);
        fs.chmodSync(roHeld, 0o555);
        expect(() => {
          roLease.assertOwnedSync();
        }).toThrow(LockLostError);
      } finally {
        fs.chmodSync(roHeld, 0o755);
      }

      // 2. Planted Unix domain socket (AF_UNIX) -> LockLostError (catches macOS EOPNOTSUPP and Linux ENXIO).
      //    Use a short `/tmp`-rooted directory so `sun_path` stays under macOS's 104-byte limit.
      const shortDir = fs.mkdtempSync("/tmp/x");
      tempDirs.push(shortDir);
      const sockLock = path.join(shortDir, "a");
      const sockLease = acquireXflockSync(sockLock, { fsync: false });
      const sockPath = path.join(sockLock, "held", `owner-${sockLease.token}.json`);
      fs.unlinkSync(sockPath);
      const srv = net.createServer();
      await new Promise<void>((resolve, reject) => {
        srv.once("error", reject);
        srv.listen(sockPath, () => {
          resolve();
        });
      });
      try {
        expect(() => {
          sockLease.assertOwnedSync();
        }).toThrow(LockLostError);
      } finally {
        await new Promise<void>((resolve) =>
          srv.close(() => {
            resolve();
          }),
        );
      }

      // 3. private: true with intermediate symlink-to-dir (no target chmod) and regular file blocker.
      const symTarget = path.join(dir, "sym_target");
      fs.mkdirSync(symTarget, { mode: 0o755 });
      fs.chmodSync(symTarget, 0o755);
      const symParent = path.join(dir, "sym_parent");
      fs.symlinkSync(symTarget, symParent);
      const symLock = path.join(symParent, "sub", "via_sym.lock");
      const prevUmask = process.umask(0o022);
      try {
        withXflockSync(symLock, { makeParents: true, private: true, fsync: false }, () => {
          expect(fs.lstatSync(symTarget).mode & 0o777).toBe(0o755);
          expect(fs.lstatSync(path.join(symParent, "sub")).mode & 0o777).toBe(0o700);
          expect(fs.lstatSync(symLock).mode & 0o777).toBe(0o700);
        });
      } finally {
        process.umask(prevUmask);
      }
      const blocker = path.join(dir, "file_blocker");
      fs.writeFileSync(blocker, "x");
      expect(() =>
        acquireXflockSync(path.join(blocker, "nested", "bad.lock"), {
          makeParents: true,
          private: true,
          fsync: false,
        }),
      ).toThrow();
    }

    // 4. Simulated cross-user private (0o700) `<lock>/held` takeover -> LockLostError.
    const privLock = path.join(dir, "priv_takeover.lock");
    let simulateOtherUser = false;
    const myEuid = baseFs.getEuid() ?? 1000;
    const privOps: RuntimeOps = {
      fs: {
        ...baseFs,
        platform: "linux",
        statfsMagic: () => 0xef53, // EXT4_SUPER_MAGIC
        getEuid: () => myEuid,
        open(p: string, flags: number, mode?: number) {
          if (simulateOtherUser && p.includes(`${path.sep}held${path.sep}owner-`)) {
            throw makeErrnoError("EACCES", "Permission denied", p);
          }
          return baseFs.open(p, flags, mode);
        },
        lstat(p: string) {
          const st = baseFs.lstat(p);
          if (simulateOtherUser && p.endsWith(`${path.sep}held`)) {
            return { ...st, uid: myEuid + 1, mode: 0o040700 };
          }
          return st;
        },
      },
      clock: defaultRuntimeOps.clock,
    };
    const privLease = acquireXflockSyncWithOps(privLock, { fsync: false }, privOps);
    simulateOtherUser = true;
    expect(() => {
      privLease.assertOwnedSync();
    }).toThrow(LockLostError);
    simulateOtherUser = false;
    expect(privLease.releaseSync()).toBe(true);

    // 5. Pure-Node explicit-timestamp EPERM boundary (A4):
    //    - verified local FS + st.uid !== euid (e.g. local FAT/exFAT) -> succeeds!
    //    - verified local FS + st.uid === euid -> throws EPERM!
    //    - remote/non-local mount (e.g. NFS all_squash, Linux SMB uid=0) + st.uid !== euid ->
    //      fails closed by propagating EPERM (never silently confirms ownership without server SETATTR)!
    const squashLock = path.join(dir, "squash.lock");
    let simulatedOwnerUid = myEuid + 99;
    let injectFutimesEperm = false;
    let simulateRemoteSquash = false;
    const localLinuxFsForSquash = makeLocalLinuxFs(baseFs);
    const squashOps: RuntimeOps = {
      fs: {
        ...localLinuxFsForSquash,
        statfsMagic: (p: string) =>
          simulateRemoteSquash ? 0x6969 : localLinuxFsForSquash.statfsMagic(p),
        getEuid: () => myEuid,
        fstat(fd: number) {
          const st = baseFs.fstat(fd);
          return injectFutimesEperm ? { ...st, uid: simulatedOwnerUid } : st;
        },
        futimes(fd: number, a: number, m: number) {
          if (injectFutimesEperm) {
            throw makeErrnoError("EPERM", "Operation not permitted");
          }
          baseFs.futimes?.(fd, a, m);
        },
      },
      clock: defaultRuntimeOps.clock,
    };
    const squashLease = acquireXflockSyncWithOps(squashLock, { fsync: false }, squashOps);
    injectFutimesEperm = true;
    squashLease.assertOwnedSync();
    simulateRemoteSquash = true;
    expect(() => {
      squashLease.assertOwnedSync();
    }).toThrow(/Operation not permitted/);
    simulateRemoteSquash = false;
    simulatedOwnerUid = myEuid;
    expect(() => {
      squashLease.assertOwnedSync();
    }).toThrow(/Operation not permitted/);
    injectFutimesEperm = false;
    expect(squashLease.releaseSync()).toBe(true);

    // 6. Happy-path assertOwnedSync() on simulated macOS never spawns `/bin/df` or `/sbin/mount`.
    if (process.platform !== "win32") {
      const macLock = path.join(dir, "mac_lazy.lock");
      let execCalls = 0;
      const macOps: RuntimeOps = {
        fs: {
          ...baseFs,
          platform: "darwin",
          execText(exe: string, args: readonly string[], env?: NodeJS.ProcessEnv) {
            execCalls += 1;
            return baseFs.execText(exe, args, env);
          },
        },
        clock: defaultRuntimeOps.clock,
      };
      const macLease = acquireXflockSyncWithOps(macLock, { fsync: false }, macOps);
      execCalls = 0;
      macLease.assertOwnedSync();
      expect(execCalls).toBe(0);
      expect(macLease.releaseSync()).toBe(true);
    }

    // 7. Simulated Linux SMB transient ENOTDIR recovery inside assertOwnedSync().
    const smbEnLock = path.join(dir, "smb_enotdir.lock");
    let injectedEnotdir = false;
    const smbEnOps: RuntimeOps = {
      fs: {
        ...baseFs,
        platform: "linux",
        statfsMagic: () => 0xfe534d42,
        lstat(p: string) {
          if (!injectedEnotdir && p.includes(`${path.sep}held${path.sep}owner-`)) {
            injectedEnotdir = true;
            throw makeErrnoError("ENOTDIR", "Not a directory", p);
          }
          return baseFs.lstat(p);
        },
      },
      clock: defaultRuntimeOps.clock,
    };
    const smbEnLease = acquireXflockSyncWithOps(smbEnLock, { fsync: false }, smbEnOps);
    smbEnLease.assertOwnedSync();
    expect(injectedEnotdir).toBe(true);
    expect(smbEnLease.releaseSync()).toBe(true);

    // 7. onContention with dead holder: does NOT fire on immediate reclaimDead: true,
    //    DOES fire with holderState: "dead" on reclaimDead: false; slow callback times out immediately.
    if (process.platform !== "win32") {
      const deadChild = spawnSync(process.execPath, ["-e", ""]);
      expect(deadChild.pid).toBeGreaterThan(0);
      const deadLock = path.join(dir, "dead_cb.lock");
      const seedLease = acquireXflockSync(deadLock, { fsync: false });
      const seedRaw = JSON.parse(
        fs.readFileSync(path.join(deadLock, "held", `owner-${seedLease.token}.json`), "utf8"),
      ) as Record<string, unknown>;
      expect(seedLease.releaseSync()).toBe(true);
      fs.mkdirSync(path.join(deadLock, "held"), { recursive: true });
      const deadTok = newLockToken();
      const matchedDeadBytes = serializeOwnerRecord({
        token: deadTok,
        owner: {
          host: seedRaw.host as string | null,
          pid: deadChild.pid,
          machine_id: seedRaw.machine_id as string | null,
          boot_id: seedRaw.boot_id as string | null,
          start: 1,
          pidns: (seedRaw.pidns as string | null | undefined) ?? null,
          timens: (seedRaw.timens as string | null | undefined) ?? null,
        },
      });
      fs.writeFileSync(path.join(deadLock, "held", `owner-${deadTok}.json`), matchedDeadBytes);

      const seenDead: LockInfo[] = [];
      let deadNowMono = 1000;
      const deadClockOps: RuntimeOps = {
        fs: baseFs,
        clock: {
          ...defaultRuntimeOps.clock,
          monotonicMs: () => deadNowMono,
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(
          deadLock,
          {
            timeoutMs: 5000,
            pollIntervalMs: 10,
            reclaimDead: false,
            fsync: false,
            onContention: (i) => {
              seenDead.push(i);
              deadNowMono += 10_000;
            },
          },
          deadClockOps,
        ),
      ).toThrow(LockTimeoutError);
      expect(seenDead).toHaveLength(1);
      expect(seenDead[0]?.holderState).toBe("dead");

      const seenReclaim: LockInfo[] = [];
      const reclaimed = acquireXflockSync(deadLock, {
        timeoutMs: 500,
        pollIntervalMs: 10,
        reclaimDead: true,
        fsync: false,
        onContention: (i) => seenReclaim.push(i),
      });
      expect(seenReclaim).toEqual([]);
      expect(reclaimed.releaseSync()).toBe(true);
    }

    // Slow onContention exceeding timeoutMs throws LockTimeoutError immediately without extra sleep.
    const slowLock = path.join(dir, "slow_cb.lock");
    const slowHolder = acquireXflockSync(slowLock, { fsync: false });
    let nowMono = 1000;
    const slowOps: RuntimeOps = {
      fs: baseFs,
      clock: {
        ...defaultRuntimeOps.clock,
        monotonicMs: () => nowMono,
        sleepSync(ms: number) {
          nowMono += ms;
          throw new Error(`unexpected sleep of ${ms}ms after callback exhausted timeout`);
        },
      },
    };
    expect(() =>
      acquireXflockSyncWithOps(
        slowLock,
        {
          timeoutMs: 50,
          pollIntervalMs: 5000,
          fsync: false,
          onContention: () => {
            nowMono += 100;
          },
        },
        slowOps,
      ),
    ).toThrow(LockTimeoutError);
    expect(slowHolder.releaseSync()).toBe(true);

    // 8. Ephemeral probeFsNow file during pruning uses 0o600 when fileMode: 0o600.
    const probeLock = path.join(dir, "priv_probe.lock");
    fs.mkdirSync(probeLock);
    fs.writeFileSync(path.join(probeLock, ".xflock-f02"), "");
    fs.writeFileSync(path.join(probeLock, `retire-${newLockToken()}.json`), "");
    const probeModes: number[] = [];
    const probeOps: RuntimeOps = {
      fs: {
        ...baseFs,
        open(p: string, flags: number, mode?: number) {
          if (path.basename(p).startsWith("retire-") && mode !== undefined) {
            probeModes.push(mode);
          }
          return baseFs.open(p, flags, mode);
        },
      },
      clock: defaultRuntimeOps.clock,
    };
    pruneExpiredSidecarsSync(probeLock, {
      nowS: null,
      ops: probeOps,
      ...({ fileMode: 0o600 } as object),
    });
    // Also exercise via private: true acquire on a lock with stale retire receipt!
    const privPruneLock = path.join(dir, "priv_prune_acq.lock");
    fs.mkdirSync(privPruneLock);
    fs.writeFileSync(path.join(privPruneLock, ".xflock-f02"), "");
    fs.writeFileSync(path.join(privPruneLock, `retire-${newLockToken()}.json`), "");
    probeModes.length = 0;
    const ppLease = acquireXflockSyncWithOps(
      privPruneLock,
      { private: true, fsync: false, timeoutMs: 500 },
      probeOps,
    );
    expect(probeModes).toContain(0o600);
    expect(ppLease.releaseSync()).toBe(true);
  });

  it("S9: refreshes inspection when a slow onContention callback exceeds timeoutMs after holder release", async () => {
    const dir = makeTempDir();
    const baseFs = createDefaultFsOps();

    for (const mode of ["sync", "async"] as const) {
      const lockPath = path.join(dir, `s9_${mode}.lock`);
      const holder = acquireXflockSync(lockPath, { fsync: false });
      let nowMono = 1000;
      const seen: LockInfo[] = [];
      const ops: RuntimeOps = {
        fs: baseFs,
        clock: {
          ...defaultRuntimeOps.clock,
          monotonicMs: () => nowMono,
          sleepSync(ms: number) {
            nowMono += ms;
            throw new Error(`unexpected sync sleep of ${ms}ms after callback exhausted timeout`);
          },
          sleepAsync(ms: number) {
            nowMono += ms;
            return Promise.reject(
              new Error(`unexpected async sleep of ${ms}ms after callback exhausted timeout`),
            );
          },
        },
      };

      const opts = {
        timeoutMs: 50,
        pollIntervalMs: 5000,
        fsync: false,
        onContention: (info: LockInfo) => {
          seen.push(info);
          expect(holder.releaseSync()).toBe(true);
          nowMono += 100;
        },
      };

      let caught: unknown;
      try {
        if (mode === "sync") {
          acquireXflockSyncWithOps(lockPath, opts, ops);
        } else {
          await acquireXflockWithOps(lockPath, opts, ops);
        }
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(LockTimeoutError);
      const te = caught as LockTimeoutError;
      expect(seen).toHaveLength(1);
      expect(seen[0]?.token).toBe(holder.token);
      // Fresh inspection after release sees no stale holder and does NOT speculatively acquire.
      expect(te.holderState).toBe("contended");
      expect(te.holderToken).toBeNull();
      expect(te.holderOwner).toBeNull();
      expect(fs.existsSync(path.join(lockPath, "held"))).toBe(false);
    }

    // If onContention both aborts `signal` synchronously AND exceeds `timeoutMs`, abort wins
    // (matching Python's `_raise_if_cancelled` check before `remaining <= 0`).
    const abortLock = path.join(dir, "s9_abort_wins.lock");
    const abortHolder = acquireXflockSync(abortLock, { fsync: false });
    let abortMono = 1000;
    const abortController = new AbortController();
    const abortOps: RuntimeOps = {
      fs: baseFs,
      clock: {
        ...defaultRuntimeOps.clock,
        monotonicMs: () => abortMono,
      },
    };
    await expect(
      acquireXflockWithOps(
        abortLock,
        {
          timeoutMs: 50,
          pollIntervalMs: 5000,
          fsync: false,
          signal: abortController.signal,
          onContention: () => {
            abortController.abort(new Error("aborted in slow callback"));
            abortMono += 100;
          },
        },
        abortOps,
      ),
    ).rejects.toThrow("aborted in slow callback");
    expect(abortHolder.releaseSync()).toBe(true);
  });

  it("S3: rejects async or thenable-returning onContention without unhandledRejection in a real Node subprocess", async () => {
    const dir = makeTempDir();
    const lockPath = path.join(dir, "s3.lock");
    const holder = await acquireXflock(lockPath, { fsync: false });

    // Upfront rejection of async functions before touching disk.
    const untouched = path.join(dir, "s3_untouched.lock");
    expect(() =>
      acquireXflockSync(untouched, {
        timeoutMs: 0,
        onContention: (async () => Promise.resolve()) as unknown as (info: LockInfo) => void,
      }),
    ).toThrow(TypeError);
    await expect(
      acquireXflock(untouched, {
        timeoutMs: 0,
        onContention: (async () => Promise.resolve()) as unknown as (info: LockInfo) => void,
      }),
    ).rejects.toThrow(TypeError);
    expect(fs.existsSync(untouched)).toBe(false);

    // Non-async callback returning a custom thenable (including one whose `.then` throws) is
    // rejected at contention time as TypeError and cleaned up.
    expect(() =>
      acquireXflockSync(lockPath, {
        timeoutMs: 500,
        pollIntervalMs: 10,
        fsync: false,
        onContention: (() => ({
          then() {
            return undefined;
          },
        })) as unknown as (info: LockInfo) => void,
      }),
    ).toThrow(TypeError);
    expect(() =>
      acquireXflockSync(lockPath, {
        timeoutMs: 500,
        pollIntervalMs: 10,
        fsync: false,
        onContention: (() => ({
          then() {
            throw new Error("hostile then");
          },
        })) as unknown as (info: LockInfo) => void,
      }),
    ).toThrow(TypeError);
    expect(fs.readdirSync(lockPath).filter((n) => n.startsWith("stage-"))).toEqual([]);
    await holder.release();

    // Real Node subprocess test: rejecting promises/async functions in both sync and async paths
    // must throw TypeError, remove stage-*, and exit 0 with zero unhandledRejection events.
    const bundleDir = makeTempDir();
    fs.writeFileSync(path.join(bundleDir, "package.json"), JSON.stringify({ type: "module" }));
    const tscCli = path.join(TS_ROOT, "node_modules", "typescript", "bin", "tsc");
    execFileSync(
      process.execPath,
      [
        tscCli,
        "src/index.ts",
        "--outDir",
        bundleDir,
        "--rootDir",
        "src",
        "--module",
        "NodeNext",
        "--moduleResolution",
        "NodeNext",
        "--target",
        "ES2022",
        "--lib",
        "ES2022,ESNext.Disposable",
        "--skipLibCheck",
        "--strict",
        "--noEmit",
        "false",
      ],
      { cwd: TS_ROOT, stdio: "pipe" },
    );
    const modUrl = pathToFileURL(path.join(bundleDir, "index.js")).href;
    const subLock = path.join(dir, "s3_sub.lock");
    const script = `
      import assert from "node:assert/strict";
      import fs from "node:fs";
      import { acquireXflock, acquireXflockSync } from ${JSON.stringify(modUrl)};

      let unhandled = 0;
      process.on("unhandledRejection", () => { unhandled += 1; });

      const lockPath = ${JSON.stringify(subLock)};
      const holder = await acquireXflock(lockPath, { fsync: false });

      // 1. async arrow directly -> TypeError in both async and sync APIs.
      await assert.rejects(
        () => acquireXflock(lockPath, {
          timeoutMs: 1000, pollIntervalMs: 10, fsync: false,
          onContention: async () => { throw new Error("boom-async"); },
        }),
        TypeError,
      );
      assert.throws(
        () => acquireXflockSync(lockPath, {
          timeoutMs: 1000, pollIntervalMs: 10, fsync: false,
          onContention: async () => { throw new Error("boom-sync"); },
        }),
        TypeError,
      );

      // 2. Non-async wrapper returning a rejecting Promise -> TypeError + no unhandledRejection.
      await assert.rejects(
        () => acquireXflock(lockPath, {
          timeoutMs: 1000, pollIntervalMs: 10, fsync: false,
          onContention: () => (async () => { throw new Error("boom-promise-async"); })(),
        }),
        TypeError,
      );
      assert.throws(
        () => acquireXflockSync(lockPath, {
          timeoutMs: 1000, pollIntervalMs: 10, fsync: false,
          onContention: () => Promise.reject(new Error("boom-promise-sync")),
        }),
        TypeError,
      );

      assert.deepEqual(
        fs.readdirSync(lockPath).filter((n) => n.startsWith("stage-")),
        [],
      );
      await holder.release();
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(unhandled, 0, "must have zero unhandledRejection events");
      console.log("S3_OK");
    `;
    const subScript = path.join(dir, "s3_probe.mjs");
    fs.writeFileSync(subScript, script, "utf8");
    const run = spawnSync(process.execPath, [subScript], { encoding: "utf8" });
    expect(run.status, `stderr=${run.stderr} stdout=${run.stdout}`).toBe(0);
    expect(run.stdout.trim()).toBe("S3_OK");
  });

  it("covers cross-OS assertOwned fault branches and container mkdir EEXIST/ESTALE init races", () => {
    const dir = makeTempDir();
    const baseFs = createDefaultFsOps();
    const localLinuxFs = makeLocalLinuxFs(baseFs);

    // 1. Cross-OS ops-injected assertOwnedSync fault branches (runs identically on Linux/macOS/Windows):
    const lp = path.join(dir, "assert_faults.lock");
    type Mode =
      | "ok"
      | "held_lutimes_estale"
      | "open_eacces_same_uid"
      | "open_eopnotsupp_socket"
      | "open_eopnotsupp_regular"
      | "fstat_not_file"
      | "fstat_estale"
      | "lstat_estale";
    let mode: Mode = "ok";
    const myEuid = baseFs.getEuid() ?? 1000;
    const faultOps: RuntimeOps = {
      fs: {
        ...localLinuxFs,
        getEuid: () => myEuid,
        lutimes(p: string, a: number, m: number) {
          if (mode === "held_lutimes_estale" && p.endsWith(`${path.sep}held`)) {
            throw makeErrnoError("ESTALE", "stale held");
          }
          if (baseFs.platform !== "win32") {
            baseFs.lutimes(p, a, m);
          } else {
            baseFs.utimes(p, a, m);
          }
        },
        open(p: string, flags: number, perm?: number) {
          if (p.includes(`${path.sep}held${path.sep}owner-`)) {
            if (mode === "open_eacces_same_uid") {
              throw makeErrnoError("EACCES", "same-uid denied");
            }
            if (mode === "open_eopnotsupp_socket" || mode === "open_eopnotsupp_regular") {
              throw makeErrnoError("EOPNOTSUPP", "socket open");
            }
          }
          return baseFs.open(p, flags, perm);
        },
        fstat(fd: number) {
          if (mode === "fstat_estale") {
            throw makeErrnoError("ESTALE", "stale fstat");
          }
          const st = baseFs.fstat(fd);
          return mode === "fstat_not_file" ? { ...st, isFile: false } : st;
        },
        lstat(p: string) {
          if (p.includes(`${path.sep}held${path.sep}owner-`)) {
            if (mode === "lstat_estale") {
              throw makeErrnoError("ESTALE", "stale lstat");
            }
            if (mode === "open_eopnotsupp_socket") {
              return { ...baseFs.lstat(p), isFile: false };
            }
          }
          const st = baseFs.lstat(p);
          if (mode === "open_eacces_same_uid" && p.endsWith(`${path.sep}held`)) {
            return { ...st, uid: myEuid };
          }
          return st;
        },
      },
      clock: defaultRuntimeOps.clock,
    };

    const lease = acquireXflockSyncWithOps(lp, { fsync: false }, faultOps);
    for (const lostMode of [
      "held_lutimes_estale",
      "open_eopnotsupp_socket",
      "fstat_not_file",
      "fstat_estale",
      "lstat_estale",
    ] as const) {
      mode = lostMode;
      expect(() => {
        lease.assertOwnedSync();
      }).toThrow(LockLostError);
    }
    mode = "open_eacces_same_uid";
    expect(() => {
      lease.assertOwnedSync();
    }).toThrow(/same-uid denied/);
    mode = "open_eopnotsupp_regular";
    expect(() => {
      lease.assertOwnedSync();
    }).toThrow(/socket open/);
    mode = "ok";
    expect(lease.releaseSync()).toBe(true);

    // 2. Container init race: peer wins `mkdir` (EEXIST) and initial post-mkdir `lstat` hits ESTALE.
    const raceLock = path.join(dir, "mkdir_race.lock");
    let racedMkdir = false;
    let racedPostStat = false;
    const raceOps: RuntimeOps = {
      fs: {
        ...localLinuxFs,
        mkdir(p: string, perm: number, recursive?: boolean) {
          if (p === raceLock && !racedMkdir) {
            racedMkdir = true;
            baseFs.mkdir(p, perm, recursive);
            throw makeErrnoError("EEXIST", "peer created container");
          }
          baseFs.mkdir(p, perm, recursive);
        },
        lstat(p: string) {
          if (p === raceLock && racedMkdir && !racedPostStat) {
            racedPostStat = true;
            throw makeErrnoError("ESTALE", "transient post-mkdir ESTALE");
          }
          return baseFs.lstat(p);
        },
      },
      clock: defaultRuntimeOps.clock,
    };
    const raceLease = acquireXflockSyncWithOps(raceLock, { fsync: false }, raceOps);
    expect(racedMkdir).toBe(true);
    expect(racedPostStat).toBe(true);
    expect(raceLease.releaseSync()).toBe(true);
  });
});
