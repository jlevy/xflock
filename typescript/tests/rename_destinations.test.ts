/**
 * What xflock must never replace when it renames (XF-PUB-03, XF-RET-01). On Windows, `node:fs`
 * replaces a file or a link to a file, whatever the source is (see `windowsRename`).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { type FsOps, type RuntimeOps, defaultRuntimeOps, makeErrnoError } from "../src/fs.js";
import { LockTimeoutError } from "../src/index.js";
import {
  acquireXflockSyncWithOps,
  pruneExpiredSidecarsSync,
  releaseXflockSyncWithOps,
} from "../src/locking.js";
import { heldDir, ownerFilename } from "../src/protocol.js";
import {
  type FaultRuntime,
  createFaultRuntime,
  entriesOf,
  makeContainer,
  writeOwnerFile,
} from "./fault_helpers.js";

const NOW = { timeoutMs: 0, fsync: false };
const WINDOWS = { platform: "win32", pidns: null, timens: null } as const;

/** Links to files need a privilege on Windows. Junctions, which are links to directories, do not. */
function mayLinkToFiles(dir: string): boolean {
  const link = path.join(dir, "probe");
  try {
    fs.symlinkSync("nowhere", link, "file");
  } catch (err) {
    expect(process.platform).toBe("win32");
    expect(err).toMatchObject({ code: "EPERM" });
    return false;
  }
  fs.unlinkSync(link);
  return true;
}

/** Check that a file and links in the place of a lock are refused, and stay as they are. */
function checkRefusals(dir: string, ops: RuntimeOps): void {
  const file = path.join(dir, "file.lock");
  fs.writeFileSync(file, "precious");
  const target = path.join(dir, "target");
  fs.mkdirSync(target);
  const dirLink = path.join(dir, "dir-link.lock");
  fs.symlinkSync(target, dirLink, "junction");
  const links = [dirLink];
  if (mayLinkToFiles(dir)) {
    for (const [name, to] of [
      ["file-link.lock", file],
      ["dangling-link.lock", path.join(dir, "nothing")],
    ] as const) {
      links.push(path.join(dir, name));
      fs.symlinkSync(to, path.join(dir, name), "file");
    }
  }
  const before = entriesOf(dir);
  for (const lockPath of [file, ...links]) {
    expect(() => acquireXflockSyncWithOps(lockPath, NOW, ops), lockPath).toThrow(
      expect.objectContaining({ code: "ENOTDIR" }),
    );
  }
  expect(fs.readFileSync(file, "utf8")).toBe("precious");
  for (const link of links) {
    expect(fs.lstatSync(link).isSymbolicLink(), link).toBe(true);
  }
  expect(fs.readdirSync(target)).toEqual([]);
  expect(entriesOf(dir)).toEqual(before);
}

/** Check that an empty directory in the place of a lock is initialized and taken, not a held lock. */
function checkDirectories(dir: string, ops: RuntimeOps): void {
  const lockPath = path.join(dir, "x.lock");
  fs.mkdirSync(lockPath);
  const { token } = acquireXflockSyncWithOps(lockPath, { timeoutMs: 5000, fsync: false }, ops);
  expect(() => acquireXflockSyncWithOps(lockPath, NOW, ops)).toThrow(LockTimeoutError);
  // Mutual exclusion rests on this: the system replaces no directory that has entries.
  const held = heldDir(lockPath);
  const stage = path.join(lockPath, "stage-test");
  fs.mkdirSync(stage);
  expect(() => {
    ops.fs.rename(stage, held);
  }).toThrow();
  fs.rmdirSync(stage);
  expect(fs.readdirSync(held)).toEqual([ownerFilename(token)]);
  expect(releaseXflockSyncWithOps(lockPath, { token }, ops)).toBe(true);
}

/**
 * Run `body` on Windows, where the first rename to `<prefix>...` fails without effect and another
 * program then creates a file with that name. The rename is tried again with the same name.
 */
function withFileAtDestination(
  prefix: string,
  body: (rt: FaultRuntime, planted: () => string) => void,
): void {
  let planted = "";
  const fsOverrides = (base: FsOps): Partial<FsOps> => ({
    rename(src, dst) {
      if (planted === "" && path.basename(dst).startsWith(prefix)) {
        planted = dst;
        fs.writeFileSync(dst, "precious");
        throw makeErrnoError("EBUSY", "resource busy or locked, rename", src);
      }
      base.rename(src, dst);
    },
  });
  const rt = createFaultRuntime({ ...WINDOWS, fsOverrides });
  try {
    body(rt, () => planted);
  } finally {
    rt.cleanup();
  }
}

describe("the destination of a rename (XF-PUB-03, XF-RET-01)", () => {
  for (const config of [{}, WINDOWS]) {
    it(`is not replaced if the lock path is a file or a link (${JSON.stringify(config)})`, () => {
      const rt = createFaultRuntime(config);
      try {
        checkRefusals(rt.rootDir, rt.ops);
        checkDirectories(rt.rootDir, rt.ops);
      } finally {
        rt.cleanup();
      }
    });
  }

  it("is not replaced if a retire receipt has the name of a file", () => {
    withFileAtDestination("retire-", (rt, planted) => {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const { token } = acquireXflockSyncWithOps(lockPath, NOW, rt.ops);
      expect(() => releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toThrow();
      expect(fs.readFileSync(planted(), "utf8")).toBe("precious");
      // The lock is still held, and a second release takes a new name.
      expect(fs.readdirSync(heldDir(lockPath))).toEqual([ownerFilename(token)]);
      expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
    });
  });

  it("is not replaced if a detached stage directory has the name of a file", () => {
    withFileAtDestination("clean-", (rt, planted) => {
      const lockPath = path.join(rt.rootDir, "x.lock");
      makeContainer(lockPath);
      const nowS = rt.clock.nowMs() / 1000;
      const token = "20200101T000000Z-000000-1111111111111111";
      const stage = path.join(lockPath, `stage-${token}`);
      writeOwnerFile(stage, { token, mtimeS: nowS - 7200 });
      pruneExpiredSidecarsSync(lockPath, { nowS, ops: rt.ops });
      expect(fs.readFileSync(planted(), "utf8")).toBe("precious");
      expect(fs.readdirSync(stage)).toEqual([ownerFilename(token)]);
    });
  });
});

describe("the lock path on this machine (XF-PUB-03, XF-PUB-06)", () => {
  // The same checks without a fake. On Windows, only these see what the system really replaces.
  for (const [name, check] of [
    ["is refused and kept if it is a file or a link", checkRefusals],
    ["is taken if it is an empty directory, but not if a lock is held there", checkDirectories],
  ] as const) {
    it(name, () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xflock-real-"));
      try {
        check(dir, defaultRuntimeOps);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
  }
});
