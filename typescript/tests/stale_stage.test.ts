import fs from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { type StatInfo, makeErrnoError } from "../src/fs.js";
import { acquireXflockSyncWithOps } from "../src/locking.js";
import { LockTimeoutError } from "../src/protocol.js";
import { createFaultRuntime } from "./fault_helpers.js";

/**
 * After a publish rename that ran and reported a refusal, a network client can still see the stage
 * directory at its old place. A failed acquisition must not take that for a rename that did not run.
 */
describe("a stage directory that only the cache of the client still has", () => {
  for (const [client, config] of [
    ["NFS", { verifiedLocal: false }],
    ["SMB", { linuxSmb: true }],
  ] as const) {
    it(`${client}: a failed acquisition asks the server and rolls back`, () => {
      let cached: { readonly stage: string; readonly stat: StatInfo } | null = null;
      let failedListings = 0;
      const rt = createFaultRuntime({
        ...config,
        fsOverrides: (inner) => ({
          rename(src, dst) {
            const stat = inner.lstat(src);
            inner.rename(src, dst);
            if (path.basename(dst) === "x.lock") {
              cached = { stage: src, stat };
              throw makeErrnoError("ENOTEMPTY", "rename ran and reported an error", dst);
            }
          },
          readdir(p) {
            if (path.basename(p) === "x.lock" && failedListings === 0) {
              failedListings += 1;
              throw makeErrnoError("EIO", "listing failed", p);
            }
            return inner.readdir(p);
          },
          lstat: (p) => (p === cached?.stage ? cached.stat : inner.lstat(p)),
          lutimes(p, atimeS, mtimeS) {
            if (client === "NFS" && cached !== null) {
              // The cached name leads to the moved directory, until `.locktmp` changes.
              if (p === cached.stage) {
                return;
              }
              if (p === path.dirname(cached.stage)) {
                cached = null;
              }
            }
            inner.lutimes(p, atimeS, mtimeS); // An SMB client sends the path to the server.
          },
        }),
      });
      try {
        let err: unknown;
        try {
          acquireXflockSyncWithOps(path.join(rt.rootDir, "x.lock"), { timeoutMs: 0 }, rt.ops);
        } catch (e) {
          err = e;
        }
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as Error).message).not.toContain("may still hold this process's record");
        expect(failedListings).toBe(1);
        expect(fs.readdirSync(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }
    });
  }
});
