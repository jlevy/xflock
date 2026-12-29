import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import {
  ForeignEntriesLeftoverError,
  InvalidLockContainerError,
  LockLostError,
  LockTimeoutError,
  LockWrongProcessError,
  XfLockError,
  acquireXflock,
  acquireXflockSync,
  cleanXflock,
  cleanXflockSync,
  inspectXflock,
  inspectXflockSync,
  isValidLockName,
  releaseXflock,
  withXflock,
  withXflockSync,
} from "../src/index.js";
import { isLinuxSmbFilesystem, makeErrnoError, mayLookInto } from "../src/fs.js";
import {
  acquireXflockSyncWithOps,
  cleanXflockSyncWithOps,
  cleanXflockWithOps,
  inspectXflockSyncWithOps,
  inspectXflockWithOps,
  pruneExpiredSidecarsSync,
  releaseXflockSyncWithOps,
  releaseXflockWithOps,
} from "../src/locking.js";
import {
  INITIAL_PIDNS,
  MARKER_FILE_NAME,
  heldDir,
  markerFile,
  newLockToken,
  ownerFilename,
} from "../src/protocol.js";
import {
  TEST_BOOT_UUID,
  TEST_MACHINE_ID_HASH,
  TEST_TIMENS,
  createFaultRuntime,
  makeContainer,
  patchStat,
  writeOwnerFile,
} from "./fault_helpers.js";

function sampleRecord(token: string, overrides: Record<string, unknown> = {}): string {
  return (
    JSON.stringify({
      xflock: "f02",
      token,
      host: "remote-worker.example",
      pid: 4242,
      machine_id: null,
      boot_id: null,
      pidns: null,
      timens: null,
      start: null,
      ...overrides,
    }) + "\n"
  );
}

describe("v0.2/v0.3 ergonomics: XfLockError, f02 containers, cleanXflock, inspectXflock, onForeignEntries", () => {
  const dirs: string[] = [];

  function mkTmp(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xflock-v02-"));
    dirs.push(dir);
    return dir;
  }

  afterEach(() => {
    while (dirs.length > 0) {
      const dir = dirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("validates XF-NAM-02 lock names including .locktmp names and runtime non-string guard", () => {
    for (const good of [
      "index.lock",
      ".xflock",
      ".app.lock",
      "_job.lock",
      "..job.lock",
      "COM0.lock",
      "foo.locktmp",
      "foo.LOCKTMP",
      ".locktmp",
      "x".repeat(128),
    ]) {
      expect(isValidLockName(good), good).toBe(true);
    }
    for (const bad of [
      "",
      "x".repeat(129),
      "-bad.lock",
      "trailing.",
      "CON",
      "nul.lock",
      "dir/app.lock",
      "dir\\app.lock",
      "caf\u00e9.lock",
    ]) {
      expect(isValidLockName(bad), bad).toBe(false);
    }
    expect(isValidLockName(null as unknown as string)).toBe(false);
    expect(isValidLockName(123 as unknown as string)).toBe(false);
  });

  it("keeps f02 locks self-contained inside <lock>/ with .xflock-f02 and no external sidecar", async () => {
    const dir = mkTmp();
    for (const name of ["settings.lock", ".settings.lock", ".xflock", "_job.lock", "..job.lock"]) {
      const lp = path.join(dir, name);
      await withXflock(lp, { fsync: false }, () => {
        expect(fs.existsSync(markerFile(lp))).toBe(true);
        expect(fs.existsSync(heldDir(lp))).toBe(true);
      });
      expect(fs.readdirSync(lp)).toEqual([MARKER_FILE_NAME]);
      expect(await cleanXflock(lp)).toBe(true);
      expect(fs.existsSync(lp)).toBe(false);
    }
    expect(fs.readdirSync(dir)).toEqual([]);

    const plain = await acquireXflock(path.join(dir, "settings.lock"), { fsync: false });
    const dot = await acquireXflock(path.join(dir, ".settings.lock"), { fsync: false });
    expect(plain.token).not.toBe(dot.token);
    expect(await dot.release()).toBe(true);
    expect(await plain.release()).toBe(true);
  });

  it("unifies protocol errors under XfLockError with token on ForeignEntriesLeftoverError", async () => {
    const dir = mkTmp();
    const lp = path.join(dir, "err.lock");
    const lease = await acquireXflock(lp, { fsync: false });

    await expect(acquireXflock(lp, { timeoutMs: 0, fsync: false })).rejects.toSatisfy(
      (err: unknown) => err instanceof XfLockError && err instanceof LockTimeoutError,
    );

    fs.writeFileSync(path.join(heldDir(lp), "junk"), "x");
    let caught: unknown;
    try {
      await lease.release();
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(XfLockError);
    expect(caught).toBeInstanceOf(ForeignEntriesLeftoverError);
    if (caught instanceof ForeignEntriesLeftoverError) {
      expect(caught.token).toBe(lease.token);
      expect(caught.entries).toEqual(["junk"]);
    }

    const lostErr = new LockLostError("lost", { lockPath: lp, token: lease.token });
    expect(lostErr).toBeInstanceOf(XfLockError);
    const wrongErr = new LockWrongProcessError("wrong", {
      lockPath: lp,
      token: lease.token,
      ownerPid: 1,
      currentPid: 2,
    });
    expect(wrongErr).toBeInstanceOf(XfLockError);
  });

  it("supports onForeignEntries callback on release, releaseSync, withXflock, and withXflockSync", async () => {
    const dir = mkTmp();

    // 1. XfLock.release({ onForeignEntries })
    const lp1 = path.join(dir, "cb1.lock");
    const l1 = await acquireXflock(lp1, { fsync: false });
    fs.writeFileSync(path.join(heldDir(lp1), ".DS_Store"), "x");
    const seen1: ForeignEntriesLeftoverError[] = [];
    expect(await l1.release({ onForeignEntries: (e) => seen1.push(e) })).toBe(true);
    expect(l1.released).toBe(true);
    expect(seen1).toHaveLength(1);
    expect(seen1[0]!.entries).toEqual([".DS_Store"]);
    expect(seen1[0]!.token).toBe(l1.token);

    // 2. XfLock.releaseSync({ onForeignEntries })
    const lp2 = path.join(dir, "cb2.lock");
    const l2 = acquireXflockSync(lp2, { fsync: false });
    fs.writeFileSync(path.join(heldDir(lp2), "stray"), "y");
    const seen2: ForeignEntriesLeftoverError[] = [];
    expect(l2.releaseSync({ onForeignEntries: (e) => seen2.push(e) })).toBe(true);
    expect(l2.released).toBe(true);
    expect(seen2).toHaveLength(1);
    expect(seen2[0]!.entries).toEqual(["stray"]);

    // 3. withXflock({ onForeignEntries }) on normal exit
    const lp3 = path.join(dir, "cb3.lock");
    const seen3: ForeignEntriesLeftoverError[] = [];
    const val3 = await withXflock(
      lp3,
      { fsync: false, onForeignEntries: (e) => seen3.push(e) },
      () => {
        fs.writeFileSync(path.join(heldDir(lp3), "junk.tmp"), "z");
        return 42;
      },
    );
    expect(val3).toBe(42);
    expect(seen3).toHaveLength(1);
    expect(seen3[0]!.entries).toEqual(["junk.tmp"]);

    // 4. withXflockSync({ onForeignEntries }) on normal exit vs body error (body error still wins)
    const lp4 = path.join(dir, "cb4.lock");
    const seen4: ForeignEntriesLeftoverError[] = [];
    const val4 = withXflockSync(
      lp4,
      { fsync: false, onForeignEntries: (e) => seen4.push(e) },
      () => {
        fs.writeFileSync(path.join(heldDir(lp4), "note.txt"), "w");
        return "ok";
      },
    );
    expect(val4).toBe("ok");
    expect(seen4).toHaveLength(1);

    const lp5 = path.join(dir, "cb5.lock");
    const seen5: ForeignEntriesLeftoverError[] = [];
    const boom = new Error("body boom");
    expect(() =>
      withXflockSync(lp5, { fsync: false, onForeignEntries: (e) => seen5.push(e) }, () => {
        fs.writeFileSync(path.join(heldDir(lp5), "after.txt"), "w");
        throw boom;
      }),
    ).toThrow(boom);
    expect(seen5).toEqual([]);
    expect(boom.message).toContain("after.txt");
  });

  it("inspects all LockStatus and LockInvalidReason states identically in async and sync modes", async () => {
    const dir = mkTmp();

    // 1. Unlocked (parent exists vs parent missing)
    const absent = path.join(dir, "absent.lock");
    for (const info of [await inspectXflock(absent), inspectXflockSync(absent)]) {
      expect(info.status).toBe("unlocked");
      expect(info.holderState).toBeNull();
      expect(info.invalidReason).toBeNull();
      expect(info.token).toBeNull();
      expect(info.recordToken).toBeNull();
      expect(info.detail).toBeNull();
    }
    const missingParent = path.join(dir, "nope", "missing.lock");
    expect((await inspectXflock(missingParent)).detail).toBe("parent directory does not exist");

    // 2. Idle marked container (unlocked) vs empty held dir (empty)
    const idle = path.join(dir, "idle.lock");
    const idleHeld = makeContainer(idle);
    expect(inspectXflockSync(idle).status).toBe("unlocked");
    fs.mkdirSync(idleHeld);
    expect(inspectXflockSync(idle).status).toBe("empty");

    // 3. Clean held lock
    const heldPath = path.join(dir, "held.lock");
    const lease = acquireXflockSync(heldPath, { fsync: false });
    const infoH = await inspectXflock(heldPath);
    expect(infoH.status).toBe("locked");
    expect(infoH.holderState).toBe(process.platform === "win32" ? "unknown" : "running");
    expect(infoH.token).toBe(lease.token);
    expect(infoH.recordToken).toBe(lease.token);
    expect(infoH.owner?.format).toBe("f02");
    expect(infoH.owner?.pid).toBe(process.pid);

    // 4. invalid: foreign_entries alongside valid owner
    fs.writeFileSync(path.join(heldDir(heldPath), ".DS_Store"), "junk");
    const infoD = inspectXflockSync(heldPath);
    expect(infoD.status).toBe("invalid");
    expect(infoD.invalidReason).toBe("foreign_entries");
    expect(infoD.token).toBe(lease.token);
    expect(infoD.foreignEntries).toEqual([".DS_Store"]);
    fs.unlinkSync(path.join(heldDir(heldPath), ".DS_Store"));
    expect(lease.releaseSync()).toBe(true);

    // 5. invalid: unreadable_record (0-byte regular file exposes recordToken and recovers)
    const zero = path.join(dir, "zero.lock");
    const tokZ = newLockToken();
    const zeroHeld = makeContainer(zero);
    fs.mkdirSync(zeroHeld);
    fs.writeFileSync(path.join(zeroHeld, `owner-${tokZ}.json`), "");
    const infoZ = await inspectXflock(zero);
    expect(infoZ.status).toBe("invalid");
    expect(infoZ.invalidReason).toBe("unreadable_record");
    expect(infoZ.token).toBeNull();
    expect(infoZ.recordToken).toBe(tokZ);
    expect(await releaseXflock(zero, { token: infoZ.recordToken! })).toBe(true);
    expect(fs.existsSync(zeroHeld)).toBe(false);

    // 6. invalid: unsupported_format (f03 and f01 inside held/)
    const f03 = path.join(dir, "f03.lock");
    const tokF03 = newLockToken();
    const f03Held = makeContainer(f03);
    fs.mkdirSync(f03Held);
    fs.writeFileSync(
      path.join(f03Held, `owner-${tokF03}.json`),
      JSON.stringify({ xflock: "f03", token: tokF03 }) + "\n",
    );
    const infoF03 = inspectXflockSync(f03);
    expect(infoF03.status).toBe("invalid");
    expect(infoF03.invalidReason).toBe("unsupported_format");
    expect(infoF03.recordToken).toBe(tokF03);
    expect(infoF03.detail?.startsWith("unsupported lock format: f03")).toBe(true);

    // 6b. invalid: legacy_f01_lock (owner-*.json directly in unmarked <lock>/)
    const legacy = path.join(dir, "legacy.lock");
    const tokLegacy = newLockToken();
    fs.mkdirSync(legacy);
    fs.writeFileSync(
      path.join(legacy, `owner-${tokLegacy}.json`),
      sampleRecord(tokLegacy, { xflock: "f01" }),
    );
    const infoLeg = inspectXflockSync(legacy);
    expect(infoLeg.status).toBe("invalid");
    expect(infoLeg.invalidReason).toBe("legacy_f01_lock");
    expect(infoLeg.recordToken).toBe(tokLegacy);
    expect(infoLeg.foreignEntries).toEqual([]);
    expect(() => acquireXflockSync(legacy, { timeoutMs: 0, fsync: false })).toThrow(
      InvalidLockContainerError,
    );

    // 7. invalid: multiple_owners
    const multi = path.join(dir, "multi.lock");
    const t1 = newLockToken();
    const t2 = newLockToken();
    const multiHeld = makeContainer(multi);
    fs.mkdirSync(multiHeld);
    fs.writeFileSync(path.join(multiHeld, `owner-${t1}.json`), sampleRecord(t1));
    fs.writeFileSync(path.join(multiHeld, `owner-${t2}.json`), sampleRecord(t2));
    fs.writeFileSync(path.join(multiHeld, "stray.txt"), "x");
    const infoM = await inspectXflock(multi);
    expect(infoM.status).toBe("invalid");
    expect(infoM.invalidReason).toBe("multiple_owners");
    expect(infoM.recordToken).toBeNull();
    expect(infoM.foreignEntries).toEqual(["stray.txt"]);

    // 8. invalid: not_a_lock + 64-entry cap + Unicode scalar sort order (U+E000 < U+10000)
    const notlock = path.join(dir, "notlock.lock");
    const notlockHeld = makeContainer(notlock);
    fs.mkdirSync(notlockHeld);
    for (let i = 0; i < 70; i += 1) {
      fs.writeFileSync(path.join(notlockHeld, `item-${String(i).padStart(3, "0")}`), "");
    }
    const infoNl = inspectXflockSync(notlock);
    expect(infoNl.status).toBe("invalid");
    expect(infoNl.invalidReason).toBe("not_a_lock");
    expect(infoNl.foreignEntries).toHaveLength(64);
    expect(infoNl.detail).toContain("showing 64 of 70");

    // Use injected readdir entries so Node 20 on Windows still exercises the real
    // U+E000 < U+10000 Unicode-scalar sort path in inspectXflock.
    const rtSort = createFaultRuntime();
    try {
      const sortDir = path.join(rtSort.rootDir, "sort.lock");
      const sortHeld = makeContainer(sortDir);
      fs.mkdirSync(sortHeld);
      const sortOps = {
        ...rtSort.ops,
        fs: {
          ...rtSort.ops.fs,
          readdir: (p: string) =>
            p === sortHeld ? ["\u{10000}", "\uE000"] : rtSort.baseFs.readdir(p),
        },
      };
      expect(inspectXflockSyncWithOps(sortDir, sortOps).foreignEntries).toEqual([
        "\uE000",
        "\u{10000}",
      ]);
    } finally {
      rtSort.cleanup();
    }

    // 9. Non-dir and invalid name errors
    const reg = path.join(dir, "regular.lock");
    fs.writeFileSync(reg, "x");
    await expect(inspectXflock(reg)).rejects.toThrow(/not a directory/i);
    expect(() => inspectXflockSync(path.join(dir, "-bad.lock"))).toThrow(RangeError);
  });

  it("cleanXflock removes empty f02 containers and refuses legacy, unmarked, or non-empty dirs", async () => {
    const rt = createFaultRuntime();
    try {
      const absent = path.join(rt.rootDir, "absent.lock");
      expect(await cleanXflockWithOps(absent, rt.ops)).toBe(false);
      expect(cleanXflockSyncWithOps(absent, rt.ops)).toBe(false);

      const empty = path.join(rt.rootDir, "idle.lock");
      makeContainer(empty);
      expect(cleanXflockSync(empty)).toBe(true);
      expect(fs.existsSync(empty)).toBe(false);

      // Non-empty marked container refuses with reason="not_empty" and preserves .xflock-f02
      const busy = path.join(rt.rootDir, "busy.lock");
      const busyHeld = makeContainer(busy);
      fs.mkdirSync(busyHeld);
      let caughtBusy: unknown;
      try {
        await cleanXflockWithOps(busy, rt.ops);
      } catch (err) {
        caughtBusy = err;
      }
      expect(caughtBusy).toBeInstanceOf(InvalidLockContainerError);
      expect((caughtBusy as InvalidLockContainerError).reason).toBe("not_empty");
      expect((caughtBusy as InvalidLockContainerError).entries).toEqual(["held"]);
      expect(fs.existsSync(markerFile(busy))).toBe(true);

      // Legacy f01 container refuses with reason="legacy_f01_lock"
      const leg = path.join(rt.rootDir, "leg.lock");
      const legTok = newLockToken();
      fs.mkdirSync(leg);
      fs.writeFileSync(
        path.join(leg, ownerFilename(legTok)),
        sampleRecord(legTok, { xflock: "f01" }),
      );
      let caughtLeg: unknown;
      try {
        cleanXflockSyncWithOps(leg, rt.ops);
      } catch (err) {
        caughtLeg = err;
      }
      expect(caughtLeg).toBeInstanceOf(InvalidLockContainerError);
      expect((caughtLeg as InvalidLockContainerError).reason).toBe("legacy_f01_lock");
      expect((caughtLeg as InvalidLockContainerError).recordToken).toBe(legTok);

      // Unmarked directory refuses with reason="not_a_lock"
      const unmarked = path.join(rt.rootDir, "unmarked.lock");
      fs.mkdirSync(unmarked);
      let caughtUnm: unknown;
      try {
        cleanXflockSync(unmarked);
      } catch (err) {
        caughtUnm = err;
      }
      expect(caughtUnm).toBeInstanceOf(InvalidLockContainerError);
      expect((caughtUnm as InvalidLockContainerError).reason).toBe("not_a_lock");
    } finally {
      rt.cleanup();
    }
  });

  it("enforces XF-PUB-08 sticky-parent ownership, xf-72ji attempt_id, xf-tsl3 mtime anchor, and xf-t0vl EREMOTEIO", async () => {
    // 1. XF-PUB-08: uses stat(<parent>) (resolving symlinked /tmp -> /private/tmp), requires
    //    S_ISVTX | S_IWOTH (0o1002), allows lockSt.uid === euid OR lockSt.uid === parent.uid,
    //    and refuses foreign uid without cross-user hint.
    const rtSticky = createFaultRuntime({
      platform: "linux",
      fsOverrides: (base) => ({
        getEuid: () => 1000,
        stat(p) {
          const st = base.stat(p);
          if (p === rtSticky.rootDir) {
            // Sticky world-writable parent owned by root (uid 0).
            return patchStat(st, { mode: (st.mode & ~0o7777) | 0o1777, uid: 0 });
          }
          return st;
        },
        lstat(p) {
          const st = base.lstat(p);
          if (p === rtSticky.rootDir) {
            // Simulate macOS /tmp symlink: lstat has NO sticky bit, only stat() does!
            return patchStat(st, { mode: (st.mode & ~0o7777) | 0o755, isSymbolicLink: true });
          }
          if (path.basename(p) === "sticky.lock") {
            return patchStat(st, { uid: 2000 });
          }
          if (path.basename(p) === "root_owned.lock") {
            return patchStat(st, { uid: 0 });
          }
          return st;
        },
      }),
    });
    try {
      const lp = path.join(rtSticky.rootDir, "sticky.lock");
      makeContainer(lp);
      let caught: unknown;
      try {
        acquireXflockSyncWithOps(lp, { timeoutMs: 0, fsync: false }, rtSticky.ops);
      } catch (err) {
        caught = err;
      }
      expect(caught).toMatchObject({ code: "EACCES" });
      expect((caught as Error).message).toContain("sticky world-writable");
      expect((caught as Error).message).not.toContain("umask 002");

      // Root-owned container (uid === parent.uid) inside sticky /tmp is allowed!
      const rootOwned = path.join(rtSticky.rootDir, "root_owned.lock");
      makeContainer(rootOwned);
      const rLease = acquireXflockSyncWithOps(
        rootOwned,
        { timeoutMs: 0, fsync: false },
        rtSticky.ops,
      );
      expect(rLease.releaseSync()).toBe(true);
    } finally {
      rtSticky.cleanup();
    }

    // Non-world-writable sticky directory (0o1770 shared group dir) allows foreign uid!
    const rtGroupSticky = createFaultRuntime({
      platform: "linux",
      fsOverrides: (base) => ({
        getEuid: () => 1000,
        stat(p) {
          const st = base.stat(p);
          if (p === rtGroupSticky.rootDir) {
            return patchStat(st, { mode: (st.mode & ~0o7777) | 0o1770, uid: 0 });
          }
          return st;
        },
        lstat(p) {
          const st = base.lstat(p);
          if (path.basename(p) === "group.lock") {
            return patchStat(st, { uid: 2000 });
          }
          return st;
        },
      }),
    });
    try {
      const lp = path.join(rtGroupSticky.rootDir, "group.lock");
      makeContainer(lp);
      const gLease = acquireXflockSyncWithOps(
        lp,
        { timeoutMs: 0, fsync: false },
        rtGroupSticky.ops,
      );
      expect(gLease.releaseSync()).toBe(true);
    } finally {
      rtGroupSticky.cleanup();
    }

    // 1b. XF-PUB-03 symlink at <lock> pointing to a valid held f02 container is refused by
    //     acquire, inspect, release, AND clean (never retiring the target lock through the link!).
    if (process.platform !== "win32") {
      const symTmp = mkTmp();
      const realLock = path.join(symTmp, "real.lock");
      const symLock = path.join(symTmp, "evil.lock");
      const realHeld = acquireXflockSync(realLock, { timeoutMs: 0, fsync: false });
      try {
        fs.symlinkSync(realLock, symLock);
        await expect(acquireXflock(symLock, { timeoutMs: 0, fsync: false })).rejects.toThrow(
          /symlink|not a directory/i,
        );
        await expect(inspectXflock(symLock)).rejects.toThrow(/symlink|not a directory/i);
        await expect(releaseXflock(symLock, { token: realHeld.token })).rejects.toThrow(
          /symlink|not a directory/i,
        );
        await expect(cleanXflock(symLock)).rejects.toThrow(/symlink|not a directory/i);
        // Real target lock MUST remain intact and held!
        expect(fs.existsSync(path.join(heldDir(realLock), ownerFilename(realHeld.token)))).toBe(
          true,
        );
      } finally {
        expect(realHeld.releaseSync()).toBe(true);
      }
    }

    // 2. xf-72ji: XfLock.releaseSync reuses the same retire-<attempt_id>.json across retries
    const retireNames: string[] = [];
    const rt72NoEffect = createFaultRuntime({
      platform: "linux",
      fsOverrides: (base) => ({
        rename(src, dst) {
          if (path.basename(dst).startsWith("retire-")) {
            retireNames.push(path.basename(dst));
            if (retireNames.length === 1) {
              throw makeErrnoError("EIO", "transient retire failure", dst);
            }
          }
          base.rename(src, dst);
        },
      }),
    });
    try {
      const lp2 = path.join(rt72NoEffect.rootDir, "retry2.lock");
      const lease = acquireXflockSyncWithOps(lp2, { timeoutMs: 0, fsync: false }, rt72NoEffect.ops);
      expect(() => lease.releaseSync()).toThrow(/transient retire failure/);
      expect(lease.released).toBe(false);
      expect(lease.releaseSync()).toBe(true);
      expect(lease.released).toBe(true);
      expect(retireNames).toHaveLength(2);
      expect(retireNames[0]).toBe(retireNames[1]);
    } finally {
      rt72NoEffect.cleanup();
    }

    // 3. xf-t0vl: Linux NFSv4 EREMOTEIO retried up to 3 times even after a slow RPC exceeds 1s
    let eremoteAttempts = 0;
    const rtT0vl = createFaultRuntime({
      platform: "linux",
      verifiedLocal: false,
      fsOverrides: (base) => ({
        rename(src, dst) {
          if (path.basename(dst).startsWith("retire-") && eremoteAttempts < 2) {
            eremoteAttempts += 1;
            rtT0vl.clock.advance(2000); // Outlasts 1s local retry cap!
            throw makeErrnoError("EREMOTEIO", "NFSv4 XDR mismatch", dst);
          }
          base.rename(src, dst);
        },
      }),
    });
    try {
      const lp = path.join(rtT0vl.rootDir, "nfs.lock");
      const lease = acquireXflockSyncWithOps(lp, { timeoutMs: 0, fsync: false }, rtT0vl.ops);
      expect(lease.releaseSync()).toBe(true);
      expect(eremoteAttempts).toBe(2);
    } finally {
      rtT0vl.cleanup();
    }

    // 4. xf-tsl3: pruning anchors on filesystem server clock (probeFsNowGen), NOT skewed local
    //    client clock (even though pure-Node lutimes writes the skewed client clock on commit!).
    const rtSkew = createFaultRuntime({ platform: "linux", verifiedLocal: false });
    try {
      const lp = path.join(rtSkew.rootDir, "skew.lock");
      makeContainer(lp);
      const serverNowS = Math.floor(Date.now() / 1000);
      const freshTok = newLockToken();
      const freshStage = path.join(lp, `stage-${freshTok}`);
      writeOwnerFile(freshStage, { token: freshTok, mtimeS: serverNowS });
      const expiredTok = newLockToken();
      const expiredStage = path.join(lp, `stage-${expiredTok}`);
      writeOwnerFile(expiredStage, { token: expiredTok, mtimeS: serverNowS - 7200 });
      // Skew local client clock +10 hours ahead of filesystem server clock!
      rtSkew.clock.nowEpochMs = (serverNowS + 36_000) * 1000;
      const lease = acquireXflockSyncWithOps(lp, { timeoutMs: 1000, fsync: false }, rtSkew.ops);
      try {
        // Fresh stage (matching token!) MUST survive while expired stage IS pruned!
        expect(fs.existsSync(freshStage)).toBe(true);
        expect(fs.existsSync(expiredStage)).toBe(false);
      } finally {
        expect(lease.releaseSync()).toBe(true);
      }
    } finally {
      rtSkew.cleanup();
    }

    // 4b. f01 record inside `<lock>/held/` reports legacy f01 guidance rather than "newer version"
    const rtF01 = createFaultRuntime({ platform: "linux" });
    try {
      const lp = path.join(rtF01.rootDir, "f01_in_held.lock");
      const held = makeContainer(lp);
      fs.mkdirSync(held);
      const tok = newLockToken();
      fs.writeFileSync(path.join(held, ownerFilename(tok)), sampleRecord(tok, { xflock: "f01" }));
      expect(() => acquireXflockSyncWithOps(lp, { timeoutMs: 0, fsync: false }, rtF01.ops)).toThrow(
        /older xflock f01 record/,
      );
    } finally {
      rtF01.cleanup();
    }

    // 5. Option 3B / XF-PRN-04: Linux SMB never lists or scans <lock>/ even during pruning,
    //    and inspectXflock reports "unlocked" for an idle initialized container on Linux SMB!
    const rtSmb = createFaultRuntime({ platform: "linux", linuxSmb: true });
    try {
      const lp = path.join(rtSmb.rootDir, "smb_noprune.lock");
      const lease = acquireXflockSyncWithOps(lp, { timeoutMs: 1000, fsync: false }, rtSmb.ops);
      expect(pruneExpiredSidecarsSync(lp, { ops: rtSmb.ops })).toBe(false);
      expect(inspectXflockSyncWithOps(lp, rtSmb.ops).status).toBe("unlisted");
      expect(lease.releaseSync()).toBe(true);
      expect(inspectXflockSyncWithOps(lp, rtSmb.ops).status).toBe("unlocked");
    } finally {
      rtSmb.cleanup();
    }
  });

  it("enforces read-only non-mutation, XF-INS-05 Linux SMB unlisted, and ESTALE churn", async () => {
    const rt = createFaultRuntime({ platform: "linux" });
    try {
      const lp = path.join(rt.rootDir, "smb.lock");
      const lpHeld = makeContainer(lp);
      fs.mkdirSync(lpHeld);
      const writes: string[] = [];

      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          mkdir: () => {
            writes.push("mkdir");
            throw new Error("unexpected mkdir");
          },
          rmdir: () => {
            writes.push("rmdir");
            throw new Error("unexpected rmdir");
          },
          unlink: () => {
            writes.push("unlink");
            throw new Error("unexpected unlink");
          },
          rename: () => {
            writes.push("rename");
            throw new Error("unexpected rename");
          },
          utimes: () => {
            writes.push("utimes");
            throw new Error("unexpected utimes");
          },
          lutimes: () => {
            writes.push("lutimes");
            throw new Error("unexpected lutimes");
          },
          statfsMagic: () => 0xfe534d42, // SMB2_SUPER_MAGIC
        },
      };

      // XF-INS-05: Linux SMB must NEVER call readdir on `<lock>/`!
      const smbOps = {
        ...ops,
        fs: {
          ...ops.fs,
          readdir: () => {
            writes.push("readdir");
            throw new Error("unexpected readdir on SMB");
          },
        },
      };
      const smbInfo = await inspectXflockWithOps(lp, smbOps);
      expect(smbInfo.status).toBe("unlisted");
      expect(smbInfo.detail).toContain("XF-INS-05");
      expect(writes).toEqual([]);

      // XF-NAM-05: Linux FUSE refusal is skipped on inspectXflock.
      const fuseOps = {
        ...ops,
        fs: {
          ...ops.fs,
          statfsMagic: () => 0x65735546, // FUSE_SUPER_MAGIC
        },
      };
      const fuseInfo = inspectXflockSyncWithOps(lp, fuseOps);
      expect(fuseInfo.status).toBe("empty");
      expect(writes).toEqual([]);

      // Operational EIO propagates directly (XF-INS-04 read-only).
      const eioOps = {
        ...ops,
        fs: {
          ...ops.fs,
          statfsMagic: () => 0xef53,
          readdir: () => {
            throw makeErrnoError("EIO", "disk error", lpHeld);
          },
        },
      };
      expect(() => inspectXflockSyncWithOps(lp, eioOps)).toThrow(/disk error/);

      // Nullable host=null, oversized, token-mismatched, and symlink owner records.
      const nullHost = path.join(rt.rootDir, "null_host.lock");
      const nhTok = newLockToken();
      const nhHeld = makeContainer(nullHost);
      fs.mkdirSync(nhHeld);
      fs.writeFileSync(
        path.join(nhHeld, `owner-${nhTok}.json`),
        JSON.stringify({
          xflock: "f02",
          token: nhTok,
          host: null,
          pid: 4242,
          machine_id: null,
          boot_id: null,
          pidns: null,
          timens: null,
          start: null,
        }),
      );
      const ext4Ops = { ...ops, fs: { ...ops.fs, statfsMagic: () => 0xef53 } };
      const nhInfo = inspectXflockSyncWithOps(nullHost, ext4Ops);
      expect(nhInfo.status).toBe("locked");
      expect(nhInfo.owner?.host).toBeNull();

      const overDir = path.join(rt.rootDir, "oversized.lock");
      const overTok = newLockToken();
      const overHeld = makeContainer(overDir);
      fs.mkdirSync(overHeld);
      fs.writeFileSync(path.join(overHeld, `owner-${overTok}.json`), " ".repeat(4097));
      const overInfo = inspectXflockSyncWithOps(overDir, ext4Ops);
      expect(overInfo.status).toBe("invalid");
      expect(overInfo.invalidReason).toBe("unreadable_record");
      expect(overInfo.recordToken).toBe(overTok);

      const misDir = path.join(rt.rootDir, "mismatch.lock");
      const misTok1 = newLockToken();
      const misTok2 = newLockToken();
      const misHeld = makeContainer(misDir);
      fs.mkdirSync(misHeld);
      fs.writeFileSync(path.join(misHeld, `owner-${misTok1}.json`), sampleRecord(misTok2));
      const misInfo = inspectXflockSyncWithOps(misDir, ext4Ops);
      expect(misInfo.status).toBe("invalid");
      expect(misInfo.invalidReason).toBe("unreadable_record");
      expect(misInfo.recordToken).toBe(misTok1);

      if (process.platform !== "win32") {
        const symOwnerDir = path.join(rt.rootDir, "sym_owner.lock");
        const symTok = newLockToken();
        const decoy = path.join(rt.rootDir, "decoy.json");
        const symHeld = makeContainer(symOwnerDir);
        fs.mkdirSync(symHeld);
        fs.writeFileSync(decoy, sampleRecord(symTok));
        fs.symlinkSync(decoy, path.join(symHeld, `owner-${symTok}.json`));
        const symInfo = inspectXflockSyncWithOps(symOwnerDir, ext4Ops);
        expect(symInfo.status).toBe("invalid");
        expect(symInfo.invalidReason).toBe("unreadable_record");
        expect(symInfo.recordToken).toBeNull();
      }

      // SMB non-dir recheck in read-only mode must never call utimes/lutimes.
      const smbFile = path.join(rt.rootDir, "smb_file.lock");
      fs.writeFileSync(smbFile, "file");
      expect(() => inspectXflockSyncWithOps(smbFile, ops)).toThrow();
      expect(writes).toEqual([]);

      // ESTALE churn returns contended without calling rmdir!
      const churn = path.join(rt.rootDir, "churn.lock");
      const tok = newLockToken();
      const churnHeld = makeContainer(churn);
      fs.mkdirSync(churnHeld);
      fs.writeFileSync(path.join(churnHeld, `owner-${tok}.json`), sampleRecord(tok));
      const estaleOps = {
        ...ops,
        fs: {
          ...ops.fs,
          statfsMagic: () => 0xef53, // EXT4
          open: () => {
            throw makeErrnoError("ESTALE", "stale", churnHeld);
          },
        },
      };
      const churnInfo = inspectXflockSyncWithOps(churn, estaleOps);
      expect(churnInfo.status).toBe("contended");
      expect(writes).toEqual([]);

      // D9 false-dead recheck: owner disappears right after dead probe -> retries -> unlocked.
      const d9 = path.join(rt.rootDir, "d9.lock");
      const d9Tok = newLockToken();
      const d9Held = makeContainer(d9);
      fs.mkdirSync(d9Held);
      const d9Owner = path.join(d9Held, `owner-${d9Tok}.json`);
      fs.writeFileSync(
        d9Owner,
        JSON.stringify({
          xflock: "f02",
          token: d9Tok,
          host: rt.ops.fs.hostname(),
          pid: 999999,
          machine_id: TEST_MACHINE_ID_HASH,
          boot_id: TEST_BOOT_UUID,
          pidns: INITIAL_PIDNS,
          timens: TEST_TIMENS,
          start: 100,
        }),
      );
      let killProbed = 0;
      const d9Ops = {
        ...ops,
        fs: {
          ...ops.fs,
          statfsMagic: () => 0xef53,
          kill0: () => {
            killProbed += 1;
            throw makeErrnoError("ESRCH", "no such process");
          },
          lstat: (target: string) => {
            if (killProbed > 0 && (target === d9Owner || target === d9Held)) {
              throw makeErrnoError("ENOENT", "gone", target);
            }
            return rt.ops.fs.lstat(target);
          },
        },
      };
      const d9Info = await inspectXflockWithOps(d9, d9Ops);
      expect(killProbed).toBe(1);
      expect(d9Info.status).toBe("unlocked");
      expect(writes).toEqual([]);
    } finally {
      rt.cleanup();
    }
  });

  it("covers f02 container init races, marker/held anomalies, SMB marker rechecks, init pruning, and cleanXflock edges", async () => {
    const rt = createFaultRuntime({ platform: "linux" });
    try {
      // 1. inspectXflock on unmarked container states: empty, 0-byte .init-*, non-0-byte .init-*,
      //    >64 foreign entries, symlink/dir marker, file/symlink held, symlink container, and ESTALE churn.
      const unmEmpty = path.join(rt.rootDir, "unm_empty.lock");
      fs.mkdirSync(unmEmpty);
      expect(inspectXflockSyncWithOps(unmEmpty, rt.ops).status).toBe("unlocked");

      const unmInit = path.join(rt.rootDir, "unm_init.lock");
      fs.mkdirSync(unmInit);
      const initName = `.init-${newLockToken()}`;
      fs.writeFileSync(path.join(unmInit, initName), "");
      expect(inspectXflockSyncWithOps(unmInit, rt.ops).status).toBe("unlocked");

      // Non-empty .init-* is treated as foreign (not_a_lock) by both inspect and acquire.
      fs.writeFileSync(path.join(unmInit, initName), "x");
      expect(inspectXflockSyncWithOps(unmInit, rt.ops)).toMatchObject({
        status: "invalid",
        invalidReason: "not_a_lock",
        foreignEntries: [initName],
      });
      expect(() =>
        acquireXflockSyncWithOps(unmInit, { timeoutMs: 0, fsync: false }, rt.ops),
      ).toThrow(InvalidLockContainerError);

      // Unmarked directory with >64 foreign entries exercises truncation in both inspect and acquire.
      const unmMany = path.join(rt.rootDir, "unm_many.lock");
      fs.mkdirSync(unmMany);
      for (let i = 0; i < 66; i += 1) {
        fs.writeFileSync(path.join(unmMany, `f-${String(i).padStart(2, "0")}`), "");
      }
      const unmManyInfo = inspectXflockSyncWithOps(unmMany, rt.ops);
      expect(unmManyInfo.invalidReason).toBe("not_a_lock");
      expect(unmManyInfo.foreignEntries).toHaveLength(64);
      expect(unmManyInfo.detail).toContain("showing 64 of 66");
      let manyErr: unknown;
      try {
        acquireXflockSyncWithOps(unmMany, { timeoutMs: 0, fsync: false }, rt.ops);
      } catch (err) {
        manyErr = err;
      }
      expect(manyErr).toBeInstanceOf(InvalidLockContainerError);
      expect((manyErr as Error).message).toContain("more)");

      // Unmarked .init-* vanishing during inspect lstat retries cleanly.
      const unmRace = path.join(rt.rootDir, "unm_race.lock");
      fs.mkdirSync(unmRace);
      const raceInit = `.init-${newLockToken()}`;
      let racePass = 0;
      const raceOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir: (p: string) => {
            if (p === unmRace) {
              racePass += 1;
              return racePass === 1 ? [raceInit] : [];
            }
            return rt.baseFs.readdir(p);
          },
        },
      };
      expect(inspectXflockSyncWithOps(unmRace, raceOps).status).toBe("unlocked");
      expect(racePass).toBe(2);

      // Non-regular .xflock-f02 (directory & symlink) refused by inspect and acquire.
      const dirMarker = path.join(rt.rootDir, "dir_marker.lock");
      fs.mkdirSync(markerFile(dirMarker), { recursive: true });
      expect(inspectXflockSyncWithOps(dirMarker, rt.ops)).toMatchObject({
        status: "invalid",
        invalidReason: "not_a_lock",
        foreignEntries: [MARKER_FILE_NAME],
      });
      expect(() =>
        acquireXflockSyncWithOps(dirMarker, { timeoutMs: 0, fsync: false }, rt.ops),
      ).toThrow(InvalidLockContainerError);

      if (process.platform !== "win32") {
        const symMarker = path.join(rt.rootDir, "sym_marker.lock");
        fs.mkdirSync(symMarker);
        const decoy = path.join(rt.rootDir, "decoy_marker");
        fs.writeFileSync(decoy, "");
        fs.symlinkSync(decoy, markerFile(symMarker));
        expect(inspectXflockSyncWithOps(symMarker, rt.ops)).toMatchObject({
          status: "invalid",
          invalidReason: "not_a_lock",
        });
        expect(() =>
          acquireXflockSyncWithOps(symMarker, { timeoutMs: 0, fsync: false }, rt.ops),
        ).toThrow(InvalidLockContainerError);

        // Symlink at `<lock>/held` and at `<lock>` itself.
        const symHeld = path.join(rt.rootDir, "sym_held.lock");
        makeContainer(symHeld);
        fs.symlinkSync(decoy, heldDir(symHeld));
        expect(inspectXflockSyncWithOps(symHeld, rt.ops)).toMatchObject({
          status: "invalid",
          invalidReason: "not_a_lock",
          foreignEntries: ["held"],
        });

        const symLock = path.join(rt.rootDir, "sym_lock.lock");
        fs.symlinkSync(dirMarker, symLock);
        expect(() => inspectXflockSyncWithOps(symLock, rt.ops)).toThrow(/symlink/i);
        expect(() => cleanXflockSyncWithOps(symLock, rt.ops)).toThrow(/symlink/i);
      }

      // Regular file at `<lock>/held` is invalid not_a_lock.
      const fileHeld = path.join(rt.rootDir, "file_held.lock");
      makeContainer(fileHeld);
      fs.writeFileSync(heldDir(fileHeld), "not-a-dir");
      expect(inspectXflockSyncWithOps(fileHeld, rt.ops)).toMatchObject({
        status: "invalid",
        invalidReason: "not_a_lock",
        foreignEntries: ["held"],
      });

      // ESTALE churn on `<lock>`, `<lock>/.xflock-f02`, `<lock>/held`, and `readdir` -> contended.
      const churnPath = path.join(rt.rootDir, "churn_paths.lock");
      const churnHeld = makeContainer(churnPath);
      fs.mkdirSync(churnHeld);
      for (const target of [churnPath, markerFile(churnPath), churnHeld]) {
        const staleOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            lstat: (p: string) => {
              if (p === target) {
                throw makeErrnoError("ESTALE", "stale handle", p);
              }
              return rt.baseFs.lstat(p);
            },
          },
        };
        expect(inspectXflockSyncWithOps(churnPath, staleOps).status).toBe("contended");
      }
      const readdirGoneOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir: (p: string) => {
            if (p === churnHeld) {
              throw makeErrnoError("ENOENT", "gone", p);
            }
            return rt.baseFs.readdir(p);
          },
        },
      };
      expect(inspectXflockSyncWithOps(churnPath, readdirGoneOps).status).toBe("unlocked");
      const readdirStaleOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir: (p: string) => {
            if (p === churnHeld) {
              throw makeErrnoError("ESTALE", "stale dir", p);
            }
            return rt.baseFs.readdir(p);
          },
        },
      };
      expect(inspectXflockSyncWithOps(churnPath, readdirStaleOps).status).toBe("contended");

      // 2. Concurrent init races: marker appears during init, readdir ENOENT retry, Win32 EEXIST rename.
      const initRace = path.join(rt.rootDir, "init_race.lock");
      fs.mkdirSync(initRace);
      let initStage = 0;
      const initRaceOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir: (p: string) => {
            if (p === initRace) {
              initStage += 1;
              if (initStage === 1) {
                throw makeErrnoError("ENOENT", "stale container", p);
              }
              if (initStage === 3) {
                fs.writeFileSync(markerFile(initRace), "");
              }
            }
            return rt.baseFs.readdir(p);
          },
        },
      };
      const initHeld = acquireXflockSyncWithOps(
        initRace,
        { timeoutMs: 1000, fsync: false },
        initRaceOps,
      );
      expect(initHeld.releaseSync()).toBe(true);

      // Win32 renameInitToMarker sees marker created concurrently -> EEXIST -> reconciles cleanly.
      const rtWin = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
      try {
        const winLock = path.join(rtWin.rootDir, "win_init.lock");
        fs.mkdirSync(winLock);
        let injectedMarker = false;
        const winOps = {
          ...rtWin.ops,
          fs: {
            ...rtWin.ops.fs,
            rename: (src: string, dst: string) => {
              if (!injectedMarker && dst === markerFile(winLock)) {
                injectedMarker = true;
                fs.writeFileSync(dst, "");
                throw makeErrnoError("EEXIST", "marker exists", dst);
              }
              rtWin.baseFs.rename(src, dst);
            },
          },
        };
        const wh = acquireXflockSyncWithOps(winLock, { timeoutMs: 500, fsync: false }, winOps);
        expect(wh.releaseSync()).toBe(true);
      } finally {
        rtWin.cleanup();
      }

      // 3. Linux SMB: lstatRegularOrRecheckSmbGen retries ENOTDIR and fast-init handles EEXIST/vanish.
      const rtSmb = createFaultRuntime({ platform: "linux", linuxSmb: true });
      try {
        const smbLock = path.join(rtSmb.rootDir, "smb_marker.lock");
        makeContainer(smbLock);
        let markerLstats = 0;
        const smbRecheckOps = {
          ...rtSmb.ops,
          fs: {
            ...rtSmb.ops.fs,
            lstat: (p: string) => {
              if (p === markerFile(smbLock)) {
                markerLstats += 1;
                if (markerLstats === 1) {
                  throw makeErrnoError("ENOTDIR", "stale SMB marker ENOTDIR", p);
                }
              }
              return rtSmb.baseFs.lstat(p);
            },
          },
        };
        const sh = acquireXflockSyncWithOps(
          smbLock,
          { timeoutMs: 500, fsync: false },
          smbRecheckOps,
        );
        expect(markerLstats).toBeGreaterThanOrEqual(2);
        expect(sh.releaseSync()).toBe(true);

        // SMB marker ENOTDIR persisting past timeout turns into LockTimeoutError via EIO.
        const smbTimeoutOps = {
          ...rtSmb.ops,
          fs: {
            ...rtSmb.ops.fs,
            lstat: (p: string) => {
              if (p === markerFile(smbLock)) {
                throw makeErrnoError("ENOTDIR", "persistent SMB marker ENOTDIR", p);
              }
              return rtSmb.baseFs.lstat(p);
            },
          },
        };
        expect(() =>
          acquireXflockSyncWithOps(smbLock, { timeoutMs: 0, fsync: false }, smbTimeoutOps),
        ).toThrow(LockTimeoutError);

        // SMB fast-init: EEXIST on createEmptyExclusiveFile reconciles cleanly; vanishing marker retries.
        const smbFast = path.join(rtSmb.rootDir, "smb_fast.lock");
        fs.mkdirSync(smbFast);
        let fastOpen = 0;
        const smbFastOps = {
          ...rtSmb.ops,
          fs: {
            ...rtSmb.ops.fs,
            open: (p: string, flags: number, mode?: number) => {
              if (p === markerFile(smbFast)) {
                fastOpen += 1;
                if (fastOpen === 1) {
                  // Simulate marker created and immediately removed (vanish -> StageVanishedError -> retry)
                  throw makeErrnoError("EEXIST", "concurrent SMB marker", p);
                }
              }
              return rtSmb.baseFs.open(p, flags, mode);
            },
          },
        };
        const sfh = acquireXflockSyncWithOps(smbFast, { timeoutMs: 500, fsync: false }, smbFastOps);
        expect(fastOpen).toBeGreaterThanOrEqual(2);
        expect(sfh.releaseSync()).toBe(true);
      } finally {
        rtSmb.cleanup();
      }

      // 4. Pruning expired 0-byte `.init-*` files while preserving fresh and non-empty `.init-*`.
      const pruneInit = path.join(rt.rootDir, "prune_init.lock");
      makeContainer(pruneInit);
      const oldZero = path.join(pruneInit, `.init-${newLockToken()}`);
      const freshZero = path.join(pruneInit, `.init-${newLockToken()}`);
      const oldNonZero = path.join(pruneInit, `.init-${newLockToken()}`);
      fs.writeFileSync(oldZero, "");
      fs.writeFileSync(freshZero, "");
      fs.writeFileSync(oldNonZero, "payload");
      const nowS = Math.floor(Date.now() / 1000);
      const oldTime = new Date((nowS - 7200) * 1000);
      fs.utimesSync(oldZero, oldTime, oldTime);
      fs.utimesSync(oldNonZero, oldTime, oldTime);
      expect(pruneExpiredSidecarsSync(pruneInit, { nowS, ops: rt.ops })).toBe(true);
      expect(fs.existsSync(oldZero)).toBe(false);
      expect(fs.existsSync(freshZero)).toBe(true);
      expect(fs.existsSync(oldNonZero)).toBe(true);

      // 5. cleanXflock edges: >10 leftover entries truncation, EACCES hint, ENOENT races, missing marker race.
      const cleanMany = path.join(rt.rootDir, "clean_many.lock");
      makeContainer(cleanMany);
      for (let i = 0; i < 12; i += 1) {
        fs.writeFileSync(path.join(cleanMany, `extra-${String(i).padStart(2, "0")}`), "");
      }
      let cleanManyErr: unknown;
      try {
        await cleanXflockWithOps(cleanMany, rt.ops);
      } catch (err) {
        cleanManyErr = err;
      }
      expect(cleanManyErr).toBeInstanceOf(InvalidLockContainerError);
      expect((cleanManyErr as InvalidLockContainerError).reason).toBe("not_empty");
      expect((cleanManyErr as Error).message).toContain("(+2 more)");

      const cleanPerm = path.join(rt.rootDir, "clean_perm.lock");
      makeContainer(cleanPerm);
      const permOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          unlink: (p: string) => {
            if (p === markerFile(cleanPerm)) {
              throw makeErrnoError("EACCES", "permission denied", p);
            }
            rt.baseFs.unlink(p);
          },
        },
      };
      expect(() => cleanXflockSyncWithOps(cleanPerm, permOps)).toThrow(/cannot clean lock/i);

      const vanishedMarkerOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir: (p: string) => (p === cleanPerm ? ["stray"] : rt.baseFs.readdir(p)),
        },
      };
      expect(() => cleanXflockSyncWithOps(cleanPerm, vanishedMarkerOps)).toThrow(
        InvalidLockContainerError,
      );

      const raceCleanOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          unlink: () => {
            throw makeErrnoError("ENOENT", "already unlinked", markerFile(cleanPerm));
          },
          rmdir: () => {
            throw makeErrnoError("ENOENT", "already removed", cleanPerm);
          },
        },
      };
      expect(cleanXflockSyncWithOps(cleanPerm, raceCleanOps)).toBe(true);
    } finally {
      rt.cleanup();
    }
  });

  it("enforces sticky-parent ownership, symlink refusal in releaseXflock, and SMB unmarked inspect", () => {
    const rt = createFaultRuntime();
    try {
      // B2: Sticky world-writable parent (0o1777) refuses a container owned by a foreign uid,
      // while allowing a container owned by either euid or the sticky parent's uid.
      const stickyLock = path.join(rt.rootDir, "sticky_foreign.lock");
      makeContainer(stickyLock);
      const foreignUidOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          getEuid: () => 1000,
          stat: (p: string) => {
            const st = rt.baseFs.stat(p);
            if (p === rt.rootDir) {
              return patchStat(st, { mode: 0o041777, uid: 0 });
            }
            return st;
          },
          lstat: (p: string) => {
            const st = rt.baseFs.lstat(p);
            if (p === stickyLock) {
              return patchStat(st, { uid: 2000 });
            }
            return st;
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(stickyLock, { timeoutMs: 0, fsync: false }, foreignUidOps),
      ).toThrow(/sticky world-writable/i);

      const parentUidOps = {
        ...foreignUidOps,
        fs: {
          ...foreignUidOps.fs,
          lstat: (p: string) => {
            const st = rt.baseFs.lstat(p);
            if (p === stickyLock) {
              return patchStat(st, { uid: 0 });
            }
            return st;
          },
        },
      };
      const parentHeld = acquireXflockSyncWithOps(
        stickyLock,
        { timeoutMs: 0, fsync: false },
        parentUidOps,
      );
      expect(parentHeld.releaseSync()).toBe(true);

      // B1: releaseXflock refuses a symlink/reparse-point at `<lock>` instead of following it.
      // Cross-platform lstat-mocked reparse-point checks (run on Windows too for coverage),
      // plus real POSIX symlinks when not on Windows.
      {
        const symPath = path.join(rt.rootDir, "reparse_lock.lock");
        makeContainer(symPath);
        const symLockOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            lstat: (p: string) => {
              const st = rt.baseFs.lstat(p);
              if (p === symPath) {
                return patchStat(st, {
                  isSymbolicLink: true,
                  isDirectory: false,
                  isFile: false,
                });
              }
              return st;
            },
          },
        };
        expect(() => inspectXflockSyncWithOps(symPath, symLockOps)).toThrow(/symlink|reparse/i);
        expect(() => cleanXflockSyncWithOps(symPath, symLockOps)).toThrow(/symlink|reparse/i);
        expect(() =>
          releaseXflockSyncWithOps(symPath, { token: newLockToken() }, symLockOps),
        ).toThrow(/ENOTDIR|not a directory|symlink|reparse/i);

        const symMarkerOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            lstat: (p: string) => {
              const st = rt.baseFs.lstat(p);
              if (p === markerFile(symPath)) {
                return patchStat(st, {
                  isSymbolicLink: true,
                  isDirectory: false,
                  isFile: false,
                });
              }
              return st;
            },
          },
        };
        expect(inspectXflockSyncWithOps(symPath, symMarkerOps)).toMatchObject({
          status: "invalid",
          invalidReason: "not_a_lock",
        });
        expect(() =>
          acquireXflockSyncWithOps(symPath, { timeoutMs: 0, fsync: false }, symMarkerOps),
        ).toThrow(InvalidLockContainerError);

        fs.mkdirSync(heldDir(symPath), { recursive: true });
        const symHeldOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            lstat: (p: string) => {
              const st = rt.baseFs.lstat(p);
              if (p === heldDir(symPath)) {
                return patchStat(st, {
                  isSymbolicLink: true,
                  isDirectory: false,
                  isFile: false,
                });
              }
              return st;
            },
          },
        };
        expect(inspectXflockSyncWithOps(symPath, symHeldOps)).toMatchObject({
          status: "invalid",
          invalidReason: "not_a_lock",
          foreignEntries: ["held"],
        });

        // Cross-platform ELOOP on `<lock>` and `.xflock-f02`, plus cleanXflock ENOENT readdir races.
        const eloopOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            lstat: (p: string) => {
              if (p === symPath) {
                throw makeErrnoError("ELOOP", "symlink loop", p);
              }
              return rt.baseFs.lstat(p);
            },
          },
        };
        expect(() => inspectXflockSyncWithOps(symPath, eloopOps)).toThrow(/symlink/i);
        expect(() => cleanXflockSyncWithOps(symPath, eloopOps)).toThrow(/symlink/i);
        expect(() =>
          acquireXflockSyncWithOps(symPath, { timeoutMs: 0, fsync: false }, eloopOps),
        ).toThrow(/symlink/i);

        const eloopMarkerOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            lstat: (p: string) => {
              if (p === markerFile(symPath)) {
                throw makeErrnoError("ELOOP", "marker symlink loop", p);
              }
              return rt.baseFs.lstat(p);
            },
          },
        };
        expect(() =>
          acquireXflockSyncWithOps(symPath, { timeoutMs: 0, fsync: false }, eloopMarkerOps),
        ).toThrow(InvalidLockContainerError);

        const cleanGoneOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            readdir: (p: string) => {
              if (p === symPath) {
                throw makeErrnoError("ENOENT", "disappeared", p);
              }
              return rt.baseFs.readdir(p);
            },
          },
        };
        expect(cleanXflockSyncWithOps(symPath, cleanGoneOps)).toBe(false);
        const unmarkedGone = path.join(rt.rootDir, "unmarked_clean_gone.lock");
        fs.mkdirSync(unmarkedGone);
        const unmarkedCleanGoneOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            readdir: (p: string) => {
              if (p === unmarkedGone) {
                throw makeErrnoError("ENOENT", "disappeared", p);
              }
              return rt.baseFs.readdir(p);
            },
          },
        };
        expect(cleanXflockSyncWithOps(unmarkedGone, unmarkedCleanGoneOps)).toBe(false);
      }

      if (process.platform !== "win32") {
        const realLock = path.join(rt.rootDir, "real_target.lock");
        const realHeld = acquireXflockSyncWithOps(realLock, { timeoutMs: 0, fsync: false }, rt.ops);
        const symLock = path.join(rt.rootDir, "sym_release.lock");
        fs.symlinkSync(realLock, symLock);
        expect(() => releaseXflockSyncWithOps(symLock, { token: realHeld.token }, rt.ops)).toThrow(
          /ENOTDIR|not a directory|symlink/i,
        );
        // Real lock remains untouched and releasable.
        expect(realHeld.releaseSync()).toBe(true);
      }

      // Linux SMB: unmarked container inspects as `unlisted` without calling `readdir` (XF-INS-05).
      const rtSmb = createFaultRuntime({ platform: "linux", linuxSmb: true });
      try {
        const unmarkedSmb = path.join(rtSmb.rootDir, "unmarked_smb.lock");
        fs.mkdirSync(unmarkedSmb);
        const noReaddirOps = {
          ...rtSmb.ops,
          fs: {
            ...rtSmb.ops.fs,
            readdir: () => {
              throw new Error("readdir must not be called on Linux SMB");
            },
          },
        };
        expect(inspectXflockSyncWithOps(unmarkedSmb, noReaddirOps)).toMatchObject({
          status: "unlisted",
        });
      } finally {
        rtSmb.cleanup();
      }

      // Unmarked container `readdir` returning ENOENT or ESTALE degrades cleanly.
      const unmarkedChurn = path.join(rt.rootDir, "unmarked_churn.lock");
      fs.mkdirSync(unmarkedChurn);
      const unmarkedEnoentOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir: (p: string) => {
            if (p === unmarkedChurn) {
              throw makeErrnoError("ENOENT", "gone", p);
            }
            return rt.baseFs.readdir(p);
          },
        },
      };
      expect(inspectXflockSyncWithOps(unmarkedChurn, unmarkedEnoentOps).status).toBe("unlocked");

      const unmarkedEstaleOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          readdir: (p: string) => {
            if (p === unmarkedChurn) {
              throw makeErrnoError("ESTALE", "stale", p);
            }
            return rt.baseFs.readdir(p);
          },
        },
      };
      expect(inspectXflockSyncWithOps(unmarkedChurn, unmarkedEstaleOps).status).toBe("unlocked");
    } finally {
      rt.cleanup();
    }
  });

  it("covers A2/A3 mount-kind gating, S1 SMB legacy sidecars, A10 marker size, S2 clean race, S6 legacy release, and S8 2nd-listdir race", async () => {
    const rt = createFaultRuntime({ platform: "linux", verifiedLocal: true });
    try {
      // 1. A2: existing path whose statfsMagic returns null must remain unknown, never parent ext4.
      const mountPoint = path.join(rt.rootDir, "mounted_smb.lock");
      fs.mkdirSync(mountPoint);
      const a2Ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          statfsMagic: (p: string) => (p === mountPoint ? null : 0xef53),
        },
      };
      expect(inspectXflockSyncWithOps(mountPoint, a2Ops).status).toBe("unlisted");

      // 1b. Live Linux SMB cifs.ko stale-dcache race: child `held` whose `lstat` returns cached
      //     non-dir while `statfsMagic(held)` returns null under confirmed SMB parent `<lock>`
      //     must classify as `linux_smb` (never falling out of SMB ENOTDIR recheck).
      const smbHeld = path.join(mountPoint, "held");
      fs.writeFileSync(smbHeld, "stale");
      const smbChildOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          statfsMagic: (p: string) => (p === mountPoint ? 0xfe534d42 : null),
        },
      };
      expect(isLinuxSmbFilesystem(smbChildOps, smbHeld)).toBe(true);
      expect(mayLookInto(smbChildOps, smbHeld)).toBe(false);

      // 1c. Cover vanished-after-lstat (falls back to ext4 parent -> other), re-lstat EIO -> unknown,
      //     and initial lstat EIO with SMB vs ext4 parent.
      let vanishCalls = 0;
      const vanishOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat: (p: string) => {
            if (p === smbHeld) {
              vanishCalls += 1;
              if (vanishCalls === 2) {
                throw makeErrnoError("ENOENT", "vanished", p);
              }
            }
            return rt.baseFs.lstat(p);
          },
          statfsMagic: (p: string) => (p === mountPoint ? 0xef53 : null),
        },
      };
      expect(mayLookInto(vanishOps, smbHeld)).toBe(true);

      let reEioCalls = 0;
      const reEioOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat: (p: string) => {
            if (p === smbHeld) {
              reEioCalls += 1;
              if (reEioCalls === 2) {
                throw makeErrnoError("EIO", "re-lstat EIO", p);
              }
            }
            return rt.baseFs.lstat(p);
          },
          statfsMagic: (p: string) => (p === mountPoint ? 0xef53 : null),
        },
      };
      expect(mayLookInto(reEioOps, smbHeld)).toBe(false);

      const eioSmbParentOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat: (p: string) => {
            if (p === smbHeld) {
              throw makeErrnoError("EIO", "lstat EIO", p);
            }
            return rt.baseFs.lstat(p);
          },
          statfsMagic: (p: string) => (p === mountPoint ? 0xfe534d42 : null),
        },
      };
      expect(isLinuxSmbFilesystem(eioSmbParentOps, smbHeld)).toBe(true);

      const eioExt4ParentOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          lstat: (p: string) => {
            if (p === smbHeld) {
              throw makeErrnoError("EIO", "lstat EIO", p);
            }
            return rt.baseFs.lstat(p);
          },
          statfsMagic: (p: string) => (p === mountPoint ? 0xef53 : null),
        },
      };
      expect(mayLookInto(eioExt4ParentOps, smbHeld)).toBe(false);
      expect(isLinuxSmbFilesystem(eioExt4ParentOps, smbHeld)).toBe(false);
      fs.unlinkSync(smbHeld);

      // 2. A3: unknown Linux mount refuses pre-existing unmarked dir with EIO (zero readdir/writes),
      //    while allowing newly created container.
      const userDir = path.join(rt.rootDir, "unk_user_data");
      fs.mkdirSync(userDir);
      fs.writeFileSync(path.join(userDir, "precious.txt"), "keep");
      const freshUnk = path.join(rt.rootDir, "unk_fresh.lock");
      const a3Ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          statfsMagic: () => null,
          readdir: (p: string) => {
            if (p === userDir || p === freshUnk) {
              throw new Error(`readdir(${p}) must not run on unknown mount`);
            }
            return rt.baseFs.readdir(p);
          },
        },
      };
      let errA3: unknown;
      try {
        acquireXflockSyncWithOps(userDir, { timeoutMs: 0, fsync: false }, a3Ops);
      } catch (e) {
        errA3 = e;
      }
      expect((errA3 as NodeJS.ErrnoException).code).toBe("EIO");
      expect(fs.existsSync(markerFile(userDir))).toBe(false);
      const leaseFresh = acquireXflockSyncWithOps(freshUnk, { timeoutMs: 0, fsync: false }, a3Ops);
      expect(fs.existsSync(markerFile(freshUnk))).toBe(true);
      expect(leaseFresh.releaseSync()).toBe(true);

      // 3. S1: Confirmed Linux SMB refuses unmarked legacy `.locktmp` sidecars via lstat only,
      //    skipping legitimate f02 lock containers named `.<name>.locktmp`.
      const smbOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          statfsMagic: () => 0xfe534d42,
          readdir: (p: string) => {
            if (path.dirname(p) === rt.rootDir) {
              throw new Error(`readdir(${p}) violated XF-INS-05 on Linux SMB`);
            }
            return rt.baseFs.readdir(p);
          },
        },
      };
      fs.mkdirSync(path.join(rt.rootDir, ".smbapp.lock.locktmp"));
      const smbApp = path.join(rt.rootDir, "smbapp.lock");
      let errS1: unknown;
      try {
        acquireXflockSyncWithOps(smbApp, { timeoutMs: 0, fsync: false }, smbOps);
      } catch (e) {
        errS1 = e;
      }
      expect(errS1).toBeInstanceOf(InvalidLockContainerError);
      expect((errS1 as InvalidLockContainerError).reason).toBe("legacy_f01_lock");
      expect(fs.existsSync(smbApp)).toBe(false);

      fs.mkdirSync(path.join(rt.rootDir, ".smbdot.lock.locktmp"));
      const smbDot = path.join(rt.rootDir, ".smbdot.lock");
      expect(() =>
        acquireXflockSyncWithOps(smbDot, { timeoutMs: 0, fsync: false }, smbOps),
      ).toThrow(InvalidLockContainerError);

      const f02Locktmp = path.join(rt.rootDir, ".smbjob.locktmp");
      fs.mkdirSync(f02Locktmp);
      fs.writeFileSync(markerFile(f02Locktmp), "");
      const smbJob = path.join(rt.rootDir, "smbjob");
      const jobLease = acquireXflockSyncWithOps(smbJob, { timeoutMs: 0, fsync: false }, smbOps);
      expect(jobLease.releaseSync()).toBe(true);

      // 4. A10: Non-empty `.xflock-f02` refused by acquire, inspect, and clean (bytes preserved).
      const nem = path.join(rt.rootDir, "nonempty_marker.lock");
      fs.mkdirSync(nem);
      fs.writeFileSync(markerFile(nem), "user bytes");
      expect(() => acquireXflockSyncWithOps(nem, { timeoutMs: 0, fsync: false }, rt.ops)).toThrow(
        InvalidLockContainerError,
      );
      expect(inspectXflockSyncWithOps(nem, rt.ops)).toMatchObject({
        status: "invalid",
        invalidReason: "not_a_lock",
      });
      expect(() => cleanXflockSyncWithOps(nem, rt.ops)).toThrow(InvalidLockContainerError);
      expect(fs.readFileSync(markerFile(nem), "utf8")).toBe("user bytes");

      // 5. S2: cleanXflock restores `.xflock-f02` on rmdir failure and maps ENOTEMPTY -> not_empty.
      const cleanRace = path.join(rt.rootDir, "clean_race.lock");
      fs.mkdirSync(cleanRace);
      fs.writeFileSync(markerFile(cleanRace), "");
      const cleanRaceOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rmdir: (p: string) => {
            if (p === cleanRace) {
              fs.writeFileSync(path.join(cleanRace, "raced"), "x");
            }
            rt.baseFs.rmdir(p);
          },
        },
      };
      let errS2: unknown;
      try {
        await cleanXflockWithOps(cleanRace, cleanRaceOps);
      } catch (e) {
        errS2 = e;
      }
      expect(errS2).toBeInstanceOf(InvalidLockContainerError);
      expect((errS2 as InvalidLockContainerError).reason).toBe("not_empty");
      expect((errS2 as InvalidLockContainerError).entries).toContain("raced");
      expect(fs.statSync(markerFile(cleanRace)).size).toBe(0);

      // 6. S6: releaseXflock / releaseXflockSync on legacy f01 `<lock>/owner-<tok>.json` throws
      //    InvalidLockContainerError(reason="legacy_f01_lock") instead of returning false.
      const f01Rel = path.join(rt.rootDir, "legacy_rel.lock");
      fs.mkdirSync(f01Rel);
      const legacyTok = "20261229T000000Z-000001-tslegacy0001";
      fs.writeFileSync(path.join(f01Rel, `owner-${legacyTok}.json`), '{"xflock":"f01"}\n');
      let errS6Sync: unknown;
      try {
        releaseXflockSyncWithOps(f01Rel, { token: legacyTok }, rt.ops);
      } catch (e) {
        errS6Sync = e;
      }
      expect(errS6Sync).toBeInstanceOf(InvalidLockContainerError);
      expect((errS6Sync as InvalidLockContainerError).reason).toBe("legacy_f01_lock");
      expect((errS6Sync as InvalidLockContainerError).recordToken).toBe(legacyTok);
      await expect(releaseXflockWithOps(f01Rel, { token: legacyTok }, rt.ops)).rejects.toThrow(
        InvalidLockContainerError,
      );
      expect(
        releaseXflockSyncWithOps(f01Rel, { token: "20261229T000000Z-000002-other0000001" }, rt.ops),
      ).toBe(false);

      // 7. S8: foreign or legacy entry arriving between 1st and 2nd readdir unlinks `.init-*`.
      for (const [label, planted, expectedReason] of [
        ["foreign", "notes.txt", "not_a_lock"],
        ["legacy", "owner-20261229T000000Z-000003-secondlist001.json", "legacy_f01_lock"],
      ] as const) {
        const lp = path.join(rt.rootDir, `second_list_${label}.lock`);
        fs.mkdirSync(lp);
        let calls = 0;
        const raceOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            readdir: (p: string) => {
              if (p === lp) {
                calls += 1;
                if (calls === 2) {
                  fs.writeFileSync(path.join(lp, planted), "x");
                }
              }
              return rt.baseFs.readdir(p);
            },
          },
        };
        let caught: unknown;
        try {
          acquireXflockSyncWithOps(lp, { timeoutMs: 0, fsync: false }, raceOps);
        } catch (e) {
          caught = e;
        }
        expect(caught).toBeInstanceOf(InvalidLockContainerError);
        expect((caught as InvalidLockContainerError).reason).toBe(expectedReason);
        expect(fs.readdirSync(lp)).toEqual([planted]);
      }
    } finally {
      rt.cleanup();
    }
  });
});
