import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { LockTimeoutError, acquireXflock } from "../src/index.js";
import {
  baseNamePath,
  joinChildPath,
  locktmpDir,
  ownerFilename,
  parentDirPath,
} from "../src/protocol.js";

describe("path syntax belongs to the host (XF-LAY-01)", () => {
  it("treats a backslash and a drive letter as ordinary characters on POSIX", () => {
    expect(parentDirPath("/tmp/a\\b/app.lock", false)).toBe("/tmp/a\\b");
    expect(baseNamePath("/tmp/a\\b/app.lock", false)).toBe("app.lock");
    expect(joinChildPath("/tmp/a\\b", "x", false)).toBe("/tmp/a\\b/x");
    expect(joinChildPath("/tmp/a\\", "x", false)).toBe("/tmp/a\\/x");
    expect(joinChildPath("C:dir", "x", false)).toBe("C:dir/x");
    expect(locktmpDir("/tmp/a\\b/app.lock", false)).toBe("/tmp/a\\b/.app.lock.locktmp");
    expect(locktmpDir("/tmp/C:dir/app.lock", false)).toBe("/tmp/C:dir/.app.lock.locktmp");
    expect(locktmpDir("C:/app.lock", false)).toBe("C:/.app.lock.locktmp");
  });

  it("splits at both separators and joins with a backslash on Windows", () => {
    expect(parentDirPath("C:\\dir\\app.lock", true)).toBe("C:\\dir");
    expect(parentDirPath("C:\\app.lock", true)).toBe("C:\\");
    expect(baseNamePath("C:/dir/app.lock", true)).toBe("app.lock");
    expect(joinChildPath("C:/dir", "x", true)).toBe("C:/dir\\x");
    expect(joinChildPath("dir", "x", true)).toBe("dir\\x");
    expect(joinChildPath("C:\\", "x", true)).toBe("C:\\x");
    expect(locktmpDir("C:\\app.lock", true)).toBe("C:\\.app.lock.locktmp");
  });

  it("excludes a second acquirer below a parent whose name looks like a Windows path", async () => {
    if (process.platform === "win32") {
      return; // These names mean something else there.
    }
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "xflock-names-"));
    const oldCwd = process.cwd();
    try {
      for (const name of ["we\\ird", "C:dir"]) {
        const parent = `${tmpDir}/${name}`;
        fs.mkdirSync(parent);
        process.chdir(tmpDir);
        for (const lockPath of [`${parent}/app.lock`, `${name}/app.lock`]) {
          const held = await acquireXflock(lockPath, { timeoutMs: 0 });
          expect(fs.readdirSync(`${parent}/app.lock`), lockPath).toEqual([
            ownerFilename(held.token),
          ]);
          const second = await acquireXflock(lockPath, { timeoutMs: 0 }).then(
            () => "acquired",
            (err: unknown) => err,
          );
          expect(second, lockPath).toBeInstanceOf(LockTimeoutError);
          expect((second as LockTimeoutError).holderState, lockPath).toBe("running");
          expect(await held.release(), lockPath).toBe(true);
          expect(fs.readdirSync(parent), lockPath).toEqual([]);
        }
      }
      expect(fs.readdirSync(tmpDir).sort()).toEqual(["C:dir", "we\\ird"]);
    } finally {
      process.chdir(oldCwd);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
