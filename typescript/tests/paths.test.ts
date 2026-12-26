import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { LockTimeoutError, acquireXflock, releaseXflock } from "../src/index.js";
import {
  baseNamePath,
  joinChildPath,
  locktmpDir,
  ownerFilename,
  parentDirPath,
  validateLockPath,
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
    expect(parentDirPath("C:/dir/app.lock", true)).toBe("C:\\dir");
    expect(parentDirPath("\\\\server\\share\\app.lock", true)).toBe("\\\\server\\share\\");
    expect(parentDirPath("\\\\?\\C:\\app.lock", true)).toBe("\\\\?\\C:\\");
    expect(parentDirPath("app.lock", true)).toBe(".");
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

/** `[input, working directory, anchored path]`, or `null` where the path is rejected. */
const WINDOWS_CASES: readonly (readonly [string, string, string | null])[] = [
  // Rooted: anchored to the drive, or to the share, of the working directory.
  [String.raw`\app.lock`, String.raw`\\server\share\dir`, String.raw`\\server\share\app.lock`],
  [String.raw`\sub\app.lock`, String.raw`\\server\share`, String.raw`\\server\share\sub\app.lock`],
  [String.raw`\app.lock`, String.raw`C:\work`, String.raw`C:\app.lock`],
  ["/app.lock", String.raw`C:\work`, String.raw`C:\app.lock`],
  [String.raw`\app.lock`, String.raw`\\?\C:\work`, String.raw`\\?\C:\app.lock`],
  [
    String.raw`\app.lock`,
    String.raw`\\?\UNC\server\share\dir`,
    String.raw`\\?\UNC\server\share\app.lock`,
  ],
  // Relative.
  ["app.lock", String.raw`C:\work`, String.raw`C:\work\app.lock`],
  ["app.lock", "C:\\", String.raw`C:\app.lock`],
  ["app.lock", String.raw`\\server\share`, String.raw`\\server\share\app.lock`],
  ["app.lock", "\\\\server\\share\\", String.raw`\\server\share\app.lock`],
  ["app.lock", String.raw`\\server\share\dir`, String.raw`\\server\share\dir\app.lock`],
  ["app.lock", String.raw`\\?\C:\work`, String.raw`\\?\C:\work\app.lock`],
  [String.raw`sub\app.lock`, String.raw`C:\work`, String.raw`C:\work\sub\app.lock`],
  ["sub/app.lock", String.raw`C:\work`, String.raw`C:\work\sub\app.lock`],
  [String.raw`.\app.lock`, String.raw`C:\work`, String.raw`C:\work\app.lock`],
  [String.raw`..\app.lock`, String.raw`C:\work\x`, String.raw`C:\work\x\..\app.lock`],
  // Drive-relative: only on the drive of the working directory.
  ["C:app.lock", String.raw`C:\work`, String.raw`C:\work\app.lock`],
  [String.raw`C:sub\app.lock`, String.raw`C:\work`, String.raw`C:\work\sub\app.lock`],
  ["c:app.lock", String.raw`C:\work`, String.raw`C:\work\app.lock`],
  ["C:app.lock", String.raw`D:\work`, null],
  ["C:app.lock", String.raw`\\server\share`, null],
  // Absolute.
  [String.raw`C:\app.lock`, String.raw`D:\work`, String.raw`C:\app.lock`],
  ["C:/app.lock", String.raw`D:\work`, String.raw`C:\app.lock`],
  ["C:\\dir\\app.lock\\", String.raw`D:\work`, String.raw`C:\dir\app.lock`],
  ["C:\\dir\\app.lock\\\\", String.raw`D:\work`, String.raw`C:\dir\app.lock`],
  ...[
    String.raw`\\server\share\app.lock`,
    "//server/share/app.lock",
    String.raw`\\?\C:\app.lock`,
    String.raw`\\?\UNC\server\share\app.lock`,
  ].map((input) => [input, String.raw`C:\work`, input.replaceAll("/", "\\")] as const),
  // A drive or a share has no name of its own, and some names are reserved.
  ...[
    String.raw`\\server\share`,
    "\\\\server\\share\\",
    String.raw`\\server`,
    String.raw`\\?\C:`,
    "\\\\?\\C:\\",
    String.raw`\\?\UNC\server\share`,
    "C:",
    "C:\\",
    "\\",
    "\\\\",
    String.raw`C:\dir\.`,
    String.raw`C:\dir\..`,
    "C:.",
    "C:..",
    String.raw`C:\dir\CON.lock`,
    "C:nul.lock",
    "1:",
    "é:",
    // A `:` follows only the letter of a drive, and `\\.\` starts the name of a device.
    String.raw`\\?\1:\app.lock`,
    String.raw`\\.\C:\app.lock`,
    String.raw`\\.\UNC\server\app.lock`,
    String.raw`\\.\UNC\server\share\app.lock`,
    String.raw`\d:\app.lock`,
    String.raw`dir\a:b\..\app.lock`,
    String.raw`C:\dir:x\app.lock`,
    String.raw`\\server\share\c:\app.lock`,
  ].map((input) => [input, String.raw`C:\work`, null] as const),
];

describe("lock path anchoring (XF-NAM-04)", () => {
  it("anchors every Windows path form as Python does", () => {
    for (const [input, cwd, anchored] of WINDOWS_CASES) {
      const label = `${input} in ${cwd}`;
      if (anchored === null) {
        expect(() => validateLockPath(input, cwd, "win32"), label).toThrow(RangeError);
      } else {
        expect(validateLockPath(input, cwd, "win32"), label).toBe(anchored);
      }
    }
  });

  it("refuses a drive that is not a letter, which node:fs cannot open", () => {
    for (const input of [
      ...["1:\\x.lock", "1:/a/x.lock", "1:x.lock", "é:\\x.lock", "::x.lock"],
      ...["a1:\\x.lock", "\u{1f600}:\\x.lock"],
    ]) {
      // Node.js takes the whole text for a name below the working directory.
      expect(path.win32.isAbsolute(input), input).toBe(false);
      for (const cwd of ["C:\\work", "1:\\work"]) {
        expect(() => validateLockPath(input, cwd, "win32"), input).toThrow(
          /has a ':' that does not follow a drive letter from A to Z/,
        );
      }
    }
    expect(() => validateLockPath("x.lock", "1:\\work", "win32")).toThrow(RangeError);
  });

  it("refuses an unpaired surrogate in a parent directory, which node:fs replaces", () => {
    for (const [root, platform] of [
      ["/srv/", "linux"],
      ["/srv/", "darwin"],
      ["C:\\srv\\", "win32"],
      ["", "linux"],
      ["", "win32"],
    ] as const) {
      for (const parent of ["\ud800", "a\udc00b", "\udc00\ud800", "\u{1f512}\ud83d"]) {
        const label = `${JSON.stringify(root + parent)} on ${platform}`;
        expect(Buffer.from(parent).toString(), label).not.toBe(parent);
        const cwd = platform === "win32" ? "C:\\work" : "/work";
        for (const [lockPath, dir] of [
          [`${root}${parent}/x.lock`, cwd],
          // It can also come from the working directory.
          ["x.lock", `${cwd}/${parent}`],
          ["./a/x.lock", `${cwd}/${parent}/b`],
        ] as const) {
          expect(() => validateLockPath(lockPath, dir, platform), label).toThrow(
            /has an unpaired surrogate/,
          );
        }
      }
    }
    expect(validateLockPath("/srv/\u{1f512}/x.lock", "/", "linux")).toBe("/srv/\u{1f512}/x.lock");
    expect(validateLockPath("/srv/\ufffd/x.lock", "/", "linux")).toBe("/srv/\ufffd/x.lock");
  });

  it("refuses to anchor to a Windows working directory without a drive or share", () => {
    for (const cwd of ["", "work", String.raw`\work`, "C:work", "C:"]) {
      expect(() => validateLockPath("app.lock", cwd, "win32"), cwd).toThrow(RangeError);
    }
  });

  it("reads the working directory only for a path that is not absolute", () => {
    const unavailable = (): string => {
      throw new Error("no working directory");
    };
    expect(validateLockPath("/srv/app.lock", unavailable, "linux")).toBe("/srv/app.lock");
    expect(validateLockPath("C:/srv/app.lock", unavailable, "win32")).toBe("C:\\srv\\app.lock");
    expect(() => validateLockPath("srv/..", unavailable, "linux")).toThrow(RangeError);
    for (const [input, platform] of [
      ["app.lock", "linux"],
      ["app.lock", "win32"],
      ["\\app.lock", "win32"],
      ["C:app.lock", "win32"],
    ] as const) {
      expect(() => validateLockPath(input, unavailable, platform), input).toThrow(
        "no working directory",
      );
    }
    expect(validateLockPath("./app.lock", () => "/", "linux")).toBe("/app.lock");
    expect(validateLockPath("../app.lock", () => "/srv/x", "linux")).toBe("/srv/x/../app.lock");
  });

  it("drops every leading `.` and its separators, so that the result has one root", () => {
    // POSIX gives a path with exactly two leading slashes a meaning of its own.
    for (const [input, cwd, anchored] of [
      [".//app.lock", "/", "/app.lock"],
      [".//./a/app.lock", "/", "/a/app.lock"],
      ["././/../app.lock", "/", "/../app.lock"],
      [".//app.lock", "/x", "/x/app.lock"],
      [".//./a/app.lock", "/x", "/x/a/app.lock"],
      ["..//app.lock", "/x", "/x/..//app.lock"],
      [".a//app.lock", "/x", "/x/.a//app.lock"],
    ] as const) {
      expect(validateLockPath(input, cwd, "linux"), `${input} in ${cwd}`).toBe(anchored);
    }
    expect(validateLockPath(String.raw`.\\app.lock`, "C:\\", "win32")).toBe(
      String.raw`C:\app.lock`,
    );
  });
});

if (process.platform === "win32") {
  describe("real directories on Windows", () => {
    const token = "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n";
    const options = { timeoutMs: 0, fsync: false } as const;
    const notADirectory = { code: "ENOTDIR" };
    let tmpDir = "";

    beforeEach(() => {
      tmpDir = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), "xflock-win-"));
    });

    afterEach(() => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it("refuses a junction as the lock and as its .locktmp directory", async () => {
      const target = path.join(tmpDir, "target");
      const sentinel = path.join(target, "keep.txt");
      fs.mkdirSync(target);
      fs.writeFileSync(sentinel, "untouched");

      const lockPath = path.join(tmpDir, "junction.lock");
      fs.symlinkSync(target, lockPath, "junction");
      await expect(acquireXflock(lockPath, options)).rejects.toMatchObject(notADirectory);
      await expect(releaseXflock(lockPath, { token })).rejects.toMatchObject(notADirectory);

      const other = path.join(tmpDir, "other.lock");
      fs.symlinkSync(target, path.join(tmpDir, ".other.lock.locktmp"), "junction");
      await expect(acquireXflock(other, options)).rejects.toMatchObject(notADirectory);

      expect(fs.readdirSync(tmpDir).sort()).toEqual([
        ".other.lock.locktmp",
        "junction.lock",
        "target",
      ]);
      expect(fs.readFileSync(sentinel, "utf8")).toBe("untouched");
    });

    it("locks a path of more than 260 characters with and without a prefix", async () => {
      let parent = tmpDir;
      while (parent.length < 275) {
        parent = path.join(parent, "seg_0123456789abcdef0123456789");
      }
      fs.mkdirSync(parent, { recursive: true });
      const plain = path.join(parent, "long.lock");
      for (const lockPath of [plain, `\\\\?\\${plain}`]) {
        const held = await acquireXflock(lockPath, options);
        expect(fs.readdirSync(plain), lockPath).toEqual([ownerFilename(held.token)]);
        await expect(acquireXflock(plain, options), lockPath).rejects.toThrow(LockTimeoutError);
        expect(await held.release(), lockPath).toBe(true);
        expect(fs.readdirSync(parent), lockPath).toEqual([]);
      }
    });
  });
}
