import * as fs from "node:fs";
import * as path from "node:path";

import { describe, expect, it } from "vitest";

import { type FsOps, type StatInfo, makeErrnoError } from "../src/fs.js";
import {
  acquireXflockSyncWithOps,
  acquireXflockWithOps,
  inspectXflockSyncWithOps,
  pruneExpiredEntriesSync,
  releaseXflockSyncWithOps,
} from "../src/locking.js";
import { LockTimeoutError, XfLockError, newLockToken, ownerFilename } from "../src/protocol.js";
import {
  type FaultRuntime,
  createFaultRuntime,
  heldOf,
  patchStat,
  writeOwnerFile,
  writeRecordIn,
} from "./fault_helpers.js";

const POSIX = process.platform !== "win32";

/** Run `fn` with a fault runtime that is cleaned up afterwards. */
function withRuntime<T>(
  fn: (rt: FaultRuntime) => T,
  fsOverrides?: (baseFs: FsOps) => Partial<FsOps>,
): T {
  const rt = createFaultRuntime(fsOverrides === undefined ? {} : { fsOverrides });
  try {
    return fn(rt);
  } finally {
    rt.cleanup();
  }
}

function errorOf(call: () => unknown): unknown {
  try {
    call();
  } catch (err) {
    return err;
  }
  throw new Error("nothing was thrown");
}

describe("the lock directory", () => {
  it("is made on first use, with the mode of a lock directory, and never removed", () => {
    withRuntime((rt) => {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const held = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
      // The mode of a lock directory, as the umask leaves it.
      const sample = path.join(rt.rootDir, "sample");
      fs.mkdirSync(sample, 0o775);
      expect(fs.statSync(lockPath).mode).toBe(fs.statSync(sample).mode);
      fs.rmdirSync(sample);
      expect(fs.readdirSync(lockPath)).toEqual(["held"]);
      expect(fs.readdirSync(heldOf(lockPath))).toEqual([ownerFilename(held.token)]);

      // A timeout and the rollback of an acquisition keep it.
      const err = errorOf(() =>
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops),
      );
      expect(err).toBeInstanceOf(LockTimeoutError);
      expect(fs.readdirSync(lockPath)).toEqual(["held"]);
      expect(held.releaseSync()).toBe(true);
      expect(fs.readdirSync(lockPath)).toEqual([]);

      // So does the pruning of the last expired entry in it.
      const oldS = rt.clock.nowMs() / 1000 - 7200;
      const token = newLockToken();
      writeRecordIn(path.join(lockPath, `stage-${token}`), { token, mtimeS: oldS });
      expect(
        pruneExpiredEntriesSync(lockPath, { nowS: rt.clock.nowMs() / 1000, ops: rt.ops }),
      ).toBe(true);
      expect(fs.readdirSync(lockPath)).toEqual([]);
    });
  });

  it("must be a directory, and so must `held` in it", () => {
    withRuntime((rt) => {
      const options = { timeoutMs: 1000, fsync: false };
      const file = path.join(rt.rootDir, "file.lock");
      fs.writeFileSync(file, "data");
      const heldFile = path.join(rt.rootDir, "held-file.lock");
      fs.mkdirSync(heldFile);
      fs.writeFileSync(heldOf(heldFile), "data");
      const cases: [string, string, RegExp][] = [
        [file, file, /lock path is not a directory/],
        [heldFile, heldOf(heldFile), /not a directory/],
      ];
      if (POSIX) {
        const target = path.join(rt.rootDir, "target");
        fs.mkdirSync(target);
        const link = path.join(rt.rootDir, "link.lock");
        fs.symlinkSync(target, link);
        const heldLink = path.join(rt.rootDir, "held-link.lock");
        fs.mkdirSync(heldLink);
        fs.symlinkSync(target, heldOf(heldLink));
        cases.push([link, link, /symlink/], [heldLink, heldOf(heldLink), /symlink/]);
      }
      for (const [lockPath, culprit, message] of cases) {
        const before = fs.lstatSync(culprit);
        for (const call of [
          () => acquireXflockSyncWithOps(lockPath, options, rt.ops),
          () => releaseXflockSyncWithOps(lockPath, { token: newLockToken() }, rt.ops),
          () => inspectXflockSyncWithOps(lockPath, rt.ops),
        ]) {
          expect(errorOf(call), lockPath).toMatchObject({ code: "ENOTDIR", message });
        }
        expect(fs.lstatSync(culprit).mtimeMs).toBe(before.mtimeMs);
      }
      expect(rt.clock.sleeps).toEqual([]);
      expect(fs.readdirSync(heldFile)).toEqual(["held"]);
      if (POSIX) {
        expect(fs.readdirSync(path.join(rt.rootDir, "target"))).toEqual([]);
        expect(fs.readdirSync(path.join(rt.rootDir, "held-link.lock"))).toEqual(["held"]);
      }
    });
  });

  it("may hold foreign entries, which block nothing and which xflock leaves alone", async () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const foreign = [".DS_Store", "notes", "stage-x", "retire-x.json"];
      fs.mkdirSync(path.join(lockPath, "notes"), { recursive: true });
      for (const name of foreign.filter((n) => n !== "notes")) {
        fs.writeFileSync(path.join(lockPath, name), "x");
      }
      const oldS = rt.clock.nowMs() / 1000 - 7200;
      for (const name of foreign) {
        fs.utimesSync(path.join(lockPath, name), oldS, oldS);
      }
      expect(inspectXflockSyncWithOps(lockPath, rt.ops)).toMatchObject({
        status: "unlocked",
        foreignEntries: [],
      });
      const held = await acquireXflockWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
      expect(inspectXflockSyncWithOps(lockPath, rt.ops)).toMatchObject({
        status: "locked",
        token: held.token,
        foreignEntries: [],
      });
      expect(
        pruneExpiredEntriesSync(lockPath, { nowS: rt.clock.nowMs() / 1000, ops: rt.ops }),
      ).toBe(false);
      expect(await held.release()).toBe(true);
      expect(fs.readdirSync(lockPath).sort()).toEqual([...foreign].sort());
    } finally {
      rt.cleanup();
    }
  });

  it("is not made or changed by an inspection", () => {
    withRuntime((rt) => {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const unlocked = { lockPath, status: "unlocked", token: null, detail: null };
      expect(inspectXflockSyncWithOps(lockPath, rt.ops)).toMatchObject(unlocked);
      expect(fs.readdirSync(rt.rootDir)).toEqual([]);
      fs.mkdirSync(lockPath);
      expect(inspectXflockSyncWithOps(lockPath, rt.ops)).toMatchObject(unlocked);
      fs.mkdirSync(heldOf(lockPath));
      expect(inspectXflockSyncWithOps(lockPath, rt.ops)).toMatchObject({ status: "empty" });
      const token = writeOwnerFile(lockPath);
      expect(inspectXflockSyncWithOps(lockPath, rt.ops)).toMatchObject({ status: "locked", token });
      expect(fs.readdirSync(lockPath)).toEqual(["held"]);
      expect(fs.readdirSync(heldOf(lockPath))).toEqual([ownerFilename(token)]);
    });
  });
});

describe("a lock of xflock 0.2 or earlier", () => {
  it("makes an acquire fail at once, with what to do, and changes nothing", async () => {
    for (const name of ["x.lock", ".x.lock"]) {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, name);
        const token = writeRecordIn(lockPath);
        const record = path.join(lockPath, ownerFilename(token));
        const oldDir = path.join(rt.rootDir, `${name.startsWith(".") ? "" : "."}${name}.locktmp`);
        const text =
          `lock ${lockPath} is held by xflock 0.2 or earlier (${record} names its process), and ` +
          `this version cannot share a lock with it: stop every program that uses xflock 0.2 or ` +
          `earlier on this lock, delete ${lockPath} and, if present, ${oldDir}, upgrade those ` +
          `programs to xflock 0.3 or later, and run this again`;
        const options = { timeoutMs: 60_000, fsync: false };
        for (const err of [
          errorOf(() => acquireXflockSyncWithOps(lockPath, options, rt.ops)),
          await acquireXflockWithOps(lockPath, options, rt.ops).catch((e: unknown) => e),
        ]) {
          expect(err).toBeInstanceOf(XfLockError);
          expect(err).not.toBeInstanceOf(LockTimeoutError);
          expect(err).toMatchObject({ message: text, lockPath });
        }
        expect(rt.clock.sleeps).toEqual([]);
        expect(fs.readdirSync(rt.rootDir)).toEqual([name]);
        expect(fs.readdirSync(lockPath)).toEqual([ownerFilename(token)]);
      } finally {
        rt.cleanup();
      }
    }

    // A listing that fails for good fails the acquire at once; a stale one makes it stage again.
    const failures: string[] = [];
    const failing = (baseFs: FsOps): Partial<FsOps> => ({
      readdir(p) {
        const code = path.basename(p) === "x.lock" ? failures.shift() : undefined;
        if (code !== undefined) {
          throw makeErrnoError(code, "listing failed", p);
        }
        return baseFs.readdir(p);
      },
    });
    withRuntime((rt) => {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const options = { timeoutMs: 60_000, fsync: false };
      failures.push("EACCES");
      const err = errorOf(() => acquireXflockSyncWithOps(lockPath, options, rt.ops));
      expect(err).toMatchObject({ code: "EACCES" });
      expect(rt.clock.sleeps).toEqual([]);
      expect(fs.readdirSync(lockPath)).toEqual([]);
      failures.push("ESTALE", "ESTALE");
      const held = acquireXflockSyncWithOps(lockPath, options, rt.ops);
      expect(failures).toEqual([]);
      expect(fs.readdirSync(lockPath)).toEqual(["held"]);
      expect(held.releaseSync()).toBe(true);
    }, failing);
  });

  it("is reported by an inspection as a lock in an unsupported format", () => {
    withRuntime((rt) => {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const token = writeRecordIn(lockPath);
      const info = inspectXflockSyncWithOps(lockPath, rt.ops);
      expect(info).toMatchObject({
        lockPath,
        status: "invalid",
        invalidReason: "unsupported_format",
        token: null,
        owner: null,
      });
      expect(info.detail).toMatch(/^lock .* is held by xflock 0\.2 or earlier .* run this again$/);
      expect(info.detail).toContain(path.join(lockPath, ownerFilename(token)));
      expect(fs.readdirSync(lockPath)).toEqual([ownerFilename(token)]);
    });
  });
});

// The rule is for POSIX only.
describe("a lock directory in a sticky directory", () => {
  const EUID = process.geteuid?.() ?? 0;
  /** The owner that the file system gives the records of this process, such as a mapped root. */
  const RECORD_UID = EUID + 1000;
  const PARENT_UID = EUID + 2000;
  const OTHER_UID = EUID + 3000;

  /**
   * A machine on which `<parent>` (`stat`, which follows a link) belongs to PARENT_UID, and
   * `x.lock` to `lockUid`. `failures` holds errors for the lookups after a stage: `stat` of
   * `<parent>` or `lstat` of `x.lock`.
   */
  function stickyRuntime(
    lockUid: number,
    options: {
      readonly parentMode?: number;
      readonly linkedParent?: boolean;
      readonly failures?: { stat?: string[]; lstat?: string[] };
    } = {},
  ): { readonly rt: FaultRuntime; readonly lockPath: string } {
    let parent = "";
    let staged = false;
    const failOnce = (call: "stat" | "lstat", p: string): void => {
      const code = staged ? options.failures?.[call]?.shift() : undefined;
      if (code !== undefined) {
        staged = false;
        throw makeErrnoError(code, `${call} failed`, p);
      }
    };
    const rt = createFaultRuntime({
      fsOverrides: (baseFs) => ({
        fstat(fd): StatInfo {
          staged = true;
          return patchStat(baseFs.fstat(fd), { uid: RECORD_UID });
        },
        stat(p): StatInfo {
          const st = baseFs.stat(p);
          if (p !== parent) {
            return st;
          }
          failOnce("stat", p);
          const mode = (st.mode & ~0o7777) | (options.parentMode ?? 0o1777);
          return patchStat(st, { uid: PARENT_UID, mode });
        },
        lstat(p): StatInfo {
          const st = baseFs.lstat(p);
          if (p !== path.join(parent, "x.lock")) {
            return st;
          }
          failOnce("lstat", p);
          return patchStat(st, { uid: lockUid });
        },
      }),
    });
    parent = rt.rootDir;
    if (options.linkedParent === true) {
      fs.mkdirSync(path.join(rt.rootDir, "real"));
      parent = path.join(rt.rootDir, "link");
      fs.symlinkSync(path.join(rt.rootDir, "real"), parent);
    }
    const lockPath = path.join(parent, "x.lock");
    fs.mkdirSync(lockPath);
    return { rt, lockPath };
  }

  /** Acquire and release `x.lock`, made before by `lockUid`. */
  function acquireMadeBy(lockUid: number, parentMode?: number): void {
    const { rt, lockPath } = stickyRuntime(lockUid, parentMode === undefined ? {} : { parentMode });
    try {
      const held = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
      expect(held.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  }

  it("is refused for an acquire if another user made it there", () => {
    if (!POSIX) {
      return;
    }
    for (const linkedParent of [false, true]) {
      const { rt, lockPath } = stickyRuntime(OTHER_UID, { linkedParent });
      try {
        const parent = path.dirname(lockPath);
        const err = errorOf(() =>
          acquireXflockSyncWithOps(lockPath, { timeoutMs: 1000, fsync: false }, rt.ops),
        );
        expect(err).toMatchObject({ code: "EPERM", path: lockPath });
        expect((err as Error).message).toBe(
          `refusing to use lock directory ${lockPath}: it belongs to another user, and ` +
            `${parent} has the sticky bit: use a directory that only the programs that share ` +
            `this lock can write, or let the owner of ${parent} create ${lockPath}`,
        );
        expect(rt.clock.sleeps).toEqual([]);
        expect(fs.readdirSync(lockPath)).toEqual([]);

        // Release and inspection do not apply the rule.
        const token = writeOwnerFile(lockPath);
        expect(inspectXflockSyncWithOps(lockPath, rt.ops)).toMatchObject({
          status: "locked",
          token,
        });
        expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
      } finally {
        rt.cleanup();
      }
    }
  });

  it("is used if the owner of the sticky directory made it, or without the bit", () => {
    if (!POSIX) {
      return;
    }
    acquireMadeBy(PARENT_UID);
    acquireMadeBy(OTHER_UID, 0o777);
  });

  it("is used if it has the owner of this process's records, though that is not the euid", () => {
    if (!POSIX) {
      return;
    }
    expect(RECORD_UID).not.toBe(EUID);
    acquireMadeBy(RECORD_UID);
  });

  it("is staged again after a lookup that fails for a moment, and refused after another", () => {
    if (!POSIX) {
      return;
    }
    const failures = { stat: ["ESTALE"], lstat: ["ENOENT"] };
    const { rt, lockPath } = stickyRuntime(PARENT_UID, { failures });
    try {
      const options = { timeoutMs: 1000, fsync: false };
      const held = acquireXflockSyncWithOps(lockPath, options, rt.ops);
      expect(failures).toEqual({ stat: [], lstat: [] });
      expect(held.releaseSync()).toBe(true);
      failures.lstat.push("EACCES");
      const err = errorOf(() => acquireXflockSyncWithOps(lockPath, options, rt.ops));
      expect(err).toMatchObject({ code: "EACCES" });
      expect(fs.readdirSync(lockPath)).toEqual([]);
    } finally {
      rt.cleanup();
    }
  });
});
