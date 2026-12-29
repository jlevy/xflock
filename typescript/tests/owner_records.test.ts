/**
 * What happens to a lock when its owner record is unusual. Each test has the name of the Python test
 * that it ports (`conformance/test-mapping/test-mapping.json`).
 */
import fs from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { LockTimeoutError } from "../src/index.js";
import { acquireXflockSyncWithOps, releaseXflockSyncWithOps } from "../src/locking.js";
import { MARKER_FILE_NAME, heldDir, newLockToken, ownerFilename } from "../src/protocol.js";
import {
  type FaultRuntime,
  createFaultRuntime,
  entriesOf,
  makeContainer,
} from "./fault_helpers.js";

const NOW = { timeoutMs: 0, fsync: false };

function withRuntime(body: (rt: FaultRuntime) => void): void {
  const rt = createFaultRuntime();
  try {
    body(rt);
  } finally {
    rt.cleanup();
  }
}

describe("owner records that no reader understands", () => {
  it("non_generated_token_is_unexpected_and_fails_closed", () => {
    const record = (token: string): string =>
      JSON.stringify({ xflock: "f02", token, host: null, pid: 99999, start: null });
    const acquireFails = (rt: FaultRuntime, lockPath: string, fileName: string): string => {
      const held = makeContainer(lockPath);
      fs.mkdirSync(held);
      fs.writeFileSync(path.join(held, fileName), record("abc_DEF-123"));
      try {
        acquireXflockSyncWithOps(lockPath, NOW, rt.ops);
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        return (err as Error).message;
      }
      return expect.unreachable("the lock was acquired");
    };
    withRuntime((rt) => {
      const byName = path.join(rt.rootDir, "name.lock");
      expect(acquireFails(rt, byName, "owner-abc_DEF-123.json")).toContain("unexpected entry");
      const byBody = path.join(rt.rootDir, "body.lock");
      expect(acquireFails(rt, byBody, ownerFilename(newLockToken()))).toContain(
        "unreadable owner-",
      );
      expect(entriesOf(rt.rootDir)).toEqual(["body.lock", "name.lock"]);
    });
  });
});

describe("names of new locks", () => {
  it("reserved_and_unsafe_lock_names_are_rejected_at_acquisition", () => {
    const names = [
      "x".repeat(129),
      "my index.lock",
      "host:port.lock",
      "\u00e9.lock",
      "bad\udcff.lock",
      "index.lock\n",
      ".",
      "..",
      "...",
      ".foo.",
      "-x.lock",
      "-app.lock",
      "trailing.",
      "NUL",
      "NUL.lock",
      "con.lock",
      "COM1.lock",
    ];
    if (process.platform !== "win32") {
      names.push("back\\slash.lock"); // On Windows a backslash separates path components.
    }
    withRuntime((rt) => {
      for (const name of names) {
        const lockPath = `${rt.rootDir}/${name}`;
        const token = newLockToken();
        const label = JSON.stringify(name);
        expect(() => acquireXflockSyncWithOps(lockPath, NOW, rt.ops), label).toThrow(
          /invalid lock path name.* 1 to 128 ASCII letters/s,
        );
        expect(() => releaseXflockSyncWithOps(lockPath, { token }, rt.ops), label).toThrow(
          /invalid lock path name/,
        );
      }
      for (const name of [
        "x".repeat(128),
        "_My-app_2..lock",
        "COM0.lock",
        "locktmp",
        ".locktmp",
        "foo.locktmp",
        ".foo.LOCKTMP",
        ".xflock",
        ".app.lock",
        ".cache.lock",
        ".NUL",
        ".con.lock",
        "..a",
        ".a-b_c",
      ]) {
        const lock = acquireXflockSyncWithOps(path.join(rt.rootDir, name), NOW, rt.ops);
        expect(lock.releaseSync(), name).toBe(true);
      }

      const dotLock = path.join(rt.rootDir, ".app.lock");
      const held = acquireXflockSyncWithOps(dotLock, NOW, rt.ops);
      try {
        expect(fs.readdirSync(dotLock).sort()).toEqual([MARKER_FILE_NAME, "held"]);
        expect(fs.readdirSync(heldDir(dotLock))).toEqual([ownerFilename(held.token)]);
        let caught: unknown;
        try {
          acquireXflockSyncWithOps(dotLock, NOW, rt.ops);
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(LockTimeoutError);
        expect((caught as LockTimeoutError).holderState).toBe("running");
        expect((caught as LockTimeoutError).holderToken).toBe(held.token);
      } finally {
        expect(held.releaseSync()).toBe(true);
      }
      expect(fs.readdirSync(dotLock)).toEqual([MARKER_FILE_NAME]);
      expect(entriesOf(rt.rootDir)).toEqual([]);
    });
  });
});
