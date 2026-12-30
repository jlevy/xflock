/** Real `fsync` calls on a real temporary directory. */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import { type LockOptions, type XfLock, acquireXflock, acquireXflockSync } from "../src/index.js";
import { heldDir, ownerFilename } from "../src/protocol.js";

describe("the fsync option", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const acquire: Readonly<
    Record<string, (lockPath: string, options: LockOptions) => XfLock | Promise<XfLock>>
  > = { acquireXflock, acquireXflockSync };

  for (const [name, fn] of Object.entries(acquire)) {
    it(`${name}: writes the owner file to disk before it publishes the lock, or not at all`, async () => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), "xflock-fsync-"));
      try {
        const lockPath = path.join(root, "x.lock");
        const heldPath = heldDir(lockPath);
        const synced: { readonly ino: bigint; readonly published: boolean }[] = [];
        const realFsync = fs.fsyncSync;
        vi.spyOn(fs, "fsyncSync").mockImplementation((fd) => {
          const { ino } = fs.fstatSync(fd, { bigint: true });
          synced.push({ ino, published: fs.existsSync(heldPath) });
          realFsync(fd);
        });

        // `true` is the default.
        for (const options of [{ timeoutMs: 0, fsync: true }, { timeoutMs: 0 }]) {
          const held = await fn(lockPath, options);
          const ownerFile = path.join(heldPath, ownerFilename(held.token));
          const { ino } = fs.statSync(ownerFile, { bigint: true });
          expect(synced).toContainEqual({ ino, published: false });
          expect(held.releaseSync()).toBe(true);
          synced.length = 0;
        }

        const held = await fn(lockPath, { timeoutMs: 0, fsync: false });
        expect(held.releaseSync()).toBe(true);
        expect(synced).toEqual([]);
      } finally {
        fs.rmSync(root, { recursive: true, force: true });
      }
    });
  }
});
