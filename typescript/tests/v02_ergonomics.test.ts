import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import {
  ForeignEntriesLeftoverError,
  LockLostError,
  LockTimeoutError,
  LockWrongProcessError,
  XfLockError,
  acquireXflock,
  acquireXflockSync,
  inspectXflock,
  inspectXflockSync,
  isValidLockName,
  releaseXflock,
  withXflock,
} from "../src/index.js";
import { makeErrnoError } from "../src/fs.js";
import { inspectXflockSyncWithOps, inspectXflockWithOps } from "../src/locking.js";
import { INITIAL_PIDNS, newLockToken } from "../src/protocol.js";
import {
  TEST_BOOT_UUID,
  TEST_MACHINE_ID_HASH,
  TEST_TIMENS,
  createFaultRuntime,
  heldOf,
} from "./fault_helpers.js";

function sampleRecord(token: string, overrides: Record<string, unknown> = {}): string {
  return (
    JSON.stringify({
      xflock: "f01",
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

describe("v0.2.0 ergonomics: XfLockError, isValidLockName, lock directories, inspectXflock", () => {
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

  it("validates XF-NAM-02 lock names including runtime non-string guard", () => {
    for (const good of [
      "index.lock",
      ".xflock",
      ".app.lock",
      "_job.lock",
      "..job.lock",
      "COM0.lock",
      "x".repeat(128),
    ]) {
      expect(isValidLockName(good)).toBe(true);
    }
    for (const bad of [
      "",
      "x".repeat(129),
      "-bad.lock",
      "trailing.",
      "foo.locktmp",
      "foo.LOCKTMP",
      ".locktmp",
      "CON",
      "nul.lock",
      "dir/app.lock",
      "dir\\app.lock",
      "caf\u00e9.lock",
    ]) {
      expect(isValidLockName(bad)).toBe(false);
    }
    expect(isValidLockName(null as unknown as string)).toBe(false);
    expect(isValidLockName(123 as unknown as string)).toBe(false);
  });

  it("keeps each lock in a directory of its own, which stays, also for dotfile names", async () => {
    const dir = mkTmp();
    const names = ["settings.lock", ".settings.lock", ".xflock", "_job.lock", "..job.lock"];
    for (const name of names) {
      const lp = path.join(dir, name);
      await withXflock(lp, { fsync: false }, () => {
        expect(fs.readdirSync(lp), name).toEqual(["held"]);
      });
      expect(fs.readdirSync(lp), name).toEqual([]);
    }
    expect(fs.readdirSync(dir).sort()).toEqual([...names].sort());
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

    fs.writeFileSync(path.join(heldOf(lp), "junk"), "x");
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

    // 2. Empty dir: `<lock>` without `held` is unlocked, and an empty `held` is empty.
    const empty = path.join(dir, "empty.lock");
    fs.mkdirSync(empty);
    expect(inspectXflockSync(empty).status).toBe("unlocked");
    expect(inspectXflockSync(empty).detail).toBeNull();
    fs.mkdirSync(heldOf(empty));
    expect(inspectXflockSync(empty).status).toBe("empty");

    // 3. Clean held lock
    const heldPath = path.join(dir, "held.lock");
    const lease = acquireXflockSync(heldPath, { fsync: false });
    const infoH = await inspectXflock(heldPath);
    expect(infoH.status).toBe("locked");
    expect(infoH.holderState).toBe(process.platform === "win32" ? "unknown" : "running");
    expect(infoH.token).toBe(lease.token);
    expect(infoH.recordToken).toBe(lease.token);
    expect(infoH.owner?.format).toBe("f01");
    expect(infoH.owner?.pid).toBe(process.pid);

    // 4. invalid: foreign_entries alongside valid owner
    fs.writeFileSync(path.join(heldPath, ".DS_Store"), "junk"); // In `<lock>`: ignored.
    expect(inspectXflockSync(heldPath)).toEqual(infoH);
    fs.unlinkSync(path.join(heldPath, ".DS_Store"));
    fs.writeFileSync(path.join(heldOf(heldPath), ".DS_Store"), "junk");
    const infoD = inspectXflockSync(heldPath);
    expect(infoD.status).toBe("invalid");
    expect(infoD.invalidReason).toBe("foreign_entries");
    expect(infoD.token).toBe(lease.token);
    expect(infoD.foreignEntries).toEqual([".DS_Store"]);
    fs.unlinkSync(path.join(heldOf(heldPath), ".DS_Store"));
    expect(lease.releaseSync()).toBe(true);

    // 5. invalid: unreadable_record (0-byte regular file exposes recordToken and recovers)
    const zero = path.join(dir, "zero.lock");
    const tokZ = newLockToken();
    fs.mkdirSync(heldOf(zero), { recursive: true });
    fs.writeFileSync(path.join(heldOf(zero), `owner-${tokZ}.json`), "");
    const infoZ = await inspectXflock(zero);
    expect(infoZ.status).toBe("invalid");
    expect(infoZ.invalidReason).toBe("unreadable_record");
    expect(infoZ.token).toBeNull();
    expect(infoZ.recordToken).toBe(tokZ);
    expect(await releaseXflock(zero, { token: infoZ.recordToken! })).toBe(true);
    expect(fs.readdirSync(zero)).toEqual([]);

    // 6. invalid: unsupported_format (f02)
    const f02 = path.join(dir, "f02.lock");
    const tokF02 = newLockToken();
    fs.mkdirSync(heldOf(f02), { recursive: true });
    fs.writeFileSync(
      path.join(heldOf(f02), `owner-${tokF02}.json`),
      JSON.stringify({ xflock: "f02", token: tokF02 }) + "\n",
    );
    const infoF02 = inspectXflockSync(f02);
    expect(infoF02.status).toBe("invalid");
    expect(infoF02.invalidReason).toBe("unsupported_format");
    expect(infoF02.recordToken).toBe(tokF02);
    expect(infoF02.detail?.startsWith("unsupported lock format: f02")).toBe(true);

    // 7. invalid: multiple_owners
    const multi = path.join(dir, "multi.lock");
    const t1 = newLockToken();
    const t2 = newLockToken();
    fs.mkdirSync(heldOf(multi), { recursive: true });
    fs.writeFileSync(path.join(heldOf(multi), `owner-${t1}.json`), sampleRecord(t1));
    fs.writeFileSync(path.join(heldOf(multi), `owner-${t2}.json`), sampleRecord(t2));
    fs.writeFileSync(path.join(heldOf(multi), "stray.txt"), "x");
    const infoM = await inspectXflock(multi);
    expect(infoM.status).toBe("invalid");
    expect(infoM.invalidReason).toBe("multiple_owners");
    expect(infoM.recordToken).toBeNull();
    expect(infoM.foreignEntries).toEqual(["stray.txt"]);

    // 8. invalid: not_a_lock + 64-entry cap + Unicode scalar sort order (U+E000 < U+10000)
    const notlock = path.join(dir, "notlock.lock");
    fs.mkdirSync(heldOf(notlock), { recursive: true });
    for (let i = 0; i < 70; i += 1) {
      fs.writeFileSync(path.join(heldOf(notlock), `item-${String(i).padStart(3, "0")}`), "");
    }
    const infoNl = inspectXflockSync(notlock);
    expect(infoNl.status).toBe("invalid");
    expect(infoNl.invalidReason).toBe("not_a_lock");
    expect(infoNl.foreignEntries).toHaveLength(64);
    expect(infoNl.detail).toContain("showing 64 of 70");

    // Use injected readdir entries so Node 20 on Windows (whose libuv rejects bare
    // supplementary-plane filenames in fs.writeFileSync with EISDIR) still exercises the
    // real U+E000 < U+10000 Unicode-scalar sort path in inspectXflock.
    const rtSort = createFaultRuntime();
    try {
      const sortDir = path.join(rtSort.rootDir, "sort.lock");
      fs.mkdirSync(heldOf(sortDir), { recursive: true });
      const sortOps = {
        ...rtSort.ops,
        fs: {
          ...rtSort.ops.fs,
          readdir: (p: string) =>
            p === heldOf(sortDir) ? ["\u{10000}", "\uE000"] : rtSort.baseFs.readdir(p),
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

  it("enforces read-only non-mutation, XF-INS-05 Linux SMB unlisted, and ESTALE churn", async () => {
    const rt = createFaultRuntime({ platform: "linux" });
    try {
      const lp = path.join(rt.rootDir, "smb.lock");
      fs.mkdirSync(heldOf(lp), { recursive: true });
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

      // XF-INS-05: Linux SMB must NEVER call readdir on `<lock>/held`!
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
            throw makeErrnoError("EIO", "disk error", lp);
          },
        },
      };
      expect(() => inspectXflockSyncWithOps(lp, eioOps)).toThrow(/disk error/);

      // Nullable host=null, oversized, token-mismatched, and symlink owner records.
      const nullHost = path.join(rt.rootDir, "null_host.lock");
      const nhTok = newLockToken();
      fs.mkdirSync(heldOf(nullHost), { recursive: true });
      fs.writeFileSync(
        path.join(heldOf(nullHost), `owner-${nhTok}.json`),
        JSON.stringify({
          xflock: "f01",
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
      fs.mkdirSync(heldOf(overDir), { recursive: true });
      fs.writeFileSync(path.join(heldOf(overDir), `owner-${overTok}.json`), " ".repeat(4097));
      const overInfo = inspectXflockSyncWithOps(overDir, ext4Ops);
      expect(overInfo.status).toBe("invalid");
      expect(overInfo.invalidReason).toBe("unreadable_record");
      expect(overInfo.recordToken).toBe(overTok);

      const misDir = path.join(rt.rootDir, "mismatch.lock");
      const misTok1 = newLockToken();
      const misTok2 = newLockToken();
      fs.mkdirSync(heldOf(misDir), { recursive: true });
      fs.writeFileSync(path.join(heldOf(misDir), `owner-${misTok1}.json`), sampleRecord(misTok2));
      const misInfo = inspectXflockSyncWithOps(misDir, ext4Ops);
      expect(misInfo.status).toBe("invalid");
      expect(misInfo.invalidReason).toBe("unreadable_record");
      expect(misInfo.recordToken).toBe(misTok1);

      if (process.platform !== "win32") {
        const symOwnerDir = path.join(rt.rootDir, "sym_owner.lock");
        const symTok = newLockToken();
        const decoy = path.join(rt.rootDir, "decoy.json");
        fs.mkdirSync(heldOf(symOwnerDir), { recursive: true });
        fs.writeFileSync(decoy, sampleRecord(symTok));
        fs.symlinkSync(decoy, path.join(heldOf(symOwnerDir), `owner-${symTok}.json`));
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
      fs.mkdirSync(heldOf(churn), { recursive: true });
      fs.writeFileSync(path.join(heldOf(churn), `owner-${tok}.json`), sampleRecord(tok));
      const estaleOps = {
        ...ops,
        fs: {
          ...ops.fs,
          statfsMagic: () => 0xef53, // EXT4
          open: () => {
            throw makeErrnoError("ESTALE", "stale", churn);
          },
        },
      };
      const churnInfo = inspectXflockSyncWithOps(churn, estaleOps);
      expect(churnInfo.status).toBe("contended");
      expect(writes).toEqual([]);

      // D9 false-dead recheck: owner disappears right after dead probe -> retries -> unlocked.
      const d9 = path.join(rt.rootDir, "d9.lock");
      const d9Tok = newLockToken();
      fs.mkdirSync(heldOf(d9), { recursive: true });
      const d9Owner = path.join(heldOf(d9), `owner-${d9Tok}.json`);
      fs.writeFileSync(
        d9Owner,
        JSON.stringify({
          xflock: "f01",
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
            if (killProbed > 0 && (target === d9Owner || target === heldOf(d9))) {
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
});
