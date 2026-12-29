import path from "node:path";

import { describe, expect, it } from "vitest";

import { type StatInfo, makeErrnoError } from "../src/fs.js";
import { acquireXflockSyncWithOps } from "../src/locking.js";
import { LockTimeoutError } from "../src/protocol.js";
import { createFaultRuntime, entriesOf, thrownBy } from "./fault_helpers.js";

/**
 * After a publish rename that ran and reported an error, a network client can still see the stage
 * directory at its old place. An acquisition must not take that for a rename that did not run.
 */
describe("a stage directory that only the cache of the client still has", () => {
  for (const [client, config, code] of [
    ["NFS", { verifiedLocal: false }, "ENOTEMPTY"],
    ["SMB", { linuxSmb: true }, "ENOTEMPTY"],
    // Nothing corrects the cache here, but the lock itself shows who holds it.
    ["lasting", { verifiedLocal: false }, "EIO"],
    ["lasting", { verifiedLocal: false }, "ETIMEDOUT"],
  ] as const) {
    const adopts = client === "lasting";
    it(`${client}, ${code}: ${adopts ? "the lock is adopted" : "a failed acquisition rolls back"}`, () => {
      let cached: { readonly stage: string; readonly stat: StatInfo } | null = null;
      let failedListings = 0;
      const rt = createFaultRuntime({
        ...config,
        fsOverrides: (inner) => ({
          rename(src, dst) {
            const stat = inner.lstat(src);
            inner.rename(src, dst);
            if (path.basename(dst) === "held" && path.basename(path.dirname(dst)) === "x.lock") {
              cached = { stage: src, stat };
              throw makeErrnoError(code, "rename ran and reported an error", dst);
            }
          },
          readdir(p) {
            if (
              path.basename(p) === "held" &&
              path.basename(path.dirname(p)) === "x.lock" &&
              failedListings === 0 &&
              !adopts
            ) {
              failedListings += 1;
              throw makeErrnoError("EIO", "listing failed", p);
            }
            return inner.readdir(p);
          },
          lstat: (p) => (p === cached?.stage ? cached.stat : inner.lstat(p)),
          lutimes(p, atimeS, mtimeS) {
            // An SMB client sends the path to the server. For the others, the cached name leads to
            // the moved directory, for NFS until `<lock>` changes.
            if (client !== "SMB" && cached !== null) {
              if (p === cached.stage) {
                return;
              }
              if (client === "NFS" && p === path.dirname(cached.stage)) {
                cached = null;
              }
            }
            inner.lutimes(p, atimeS, mtimeS);
          },
        }),
      });
      try {
        const acquire = () =>
          acquireXflockSyncWithOps(path.join(rt.rootDir, "x.lock"), { timeoutMs: 0 }, rt.ops);
        if (adopts) {
          const held = acquire();
          cached = null;
          expect(held.releaseSync()).toBe(true);
        } else {
          const err = thrownBy(acquire);
          expect(err).toBeInstanceOf(LockTimeoutError);
          expect((err as Error).message).not.toContain("may still hold this process's record");
          expect(failedListings).toBe(client === "SMB" ? 0 : 1); // SMB is never listed.
        }
        expect(entriesOf(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }
    });
  }
});
