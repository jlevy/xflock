import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import { type FsOps, createDefaultFsOps, makeErrnoError, withEintrRetry } from "../src/fs.js";
import { LockTimeoutError, acquireXflockSync, cleanXflockSync } from "../src/index.js";
import { MARKER_FILE_NAME, heldDir } from "../src/protocol.js";
import { createFaultRuntime, entriesOf } from "./fault_helpers.js";

type AnyCall = (...args: unknown[]) => unknown;

function interrupted(): Error {
  return makeErrnoError("EINTR", "interrupted system call");
}

/** Name every function member of `ops`. */
function functionMembers(ops: FsOps): (keyof FsOps)[] {
  return (Object.keys(ops) as (keyof FsOps)[]).filter((name) => typeof ops[name] === "function");
}

describe("interrupted system calls (EINTR)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("repeats every FsOps call except close until it returns anything else", () => {
    const base = createDefaultFsOps();
    const names = functionMembers(base);
    expect(names).toEqual(expect.arrayContaining(["rename", "read", "close"]));

    for (const name of names) {
      const calls: unknown[][] = [];
      const answer = { from: name };
      const fake: AnyCall = (...args) => {
        calls.push(args);
        if (calls.length <= 2) {
          throw interrupted();
        }
        return answer;
      };
      const wrapped = withEintrRetry({ ...base, [name]: fake });
      const result = (wrapped[name] as AnyCall)("a", 1);
      if (name === "close") {
        expect(result, name).toBeUndefined();
        expect(calls, name).toEqual([["a", 1]]);
      } else {
        expect(result, name).toBe(answer);
        expect(calls, name).toEqual([
          ["a", 1],
          ["a", 1],
          ["a", 1],
        ]);
      }
    }
  });

  it("reports any other error at once and keeps the data members", () => {
    const base = createDefaultFsOps();
    for (const name of functionMembers(base)) {
      let calls = 0;
      const wrapped = withEintrRetry({
        ...base,
        [name]: () => {
          calls += 1;
          throw makeErrnoError("EIO", "Input/output error");
        },
      });
      expect(() => (wrapped[name] as AnyCall)("a"), name).toThrow("Input/output error");
      expect(calls, name).toBe(1);
      expect(wrapped.platform).toBe(base.platform);
      expect(wrapped.osConstants).toBe(base.osConstants);
      expect(Object.keys(wrapped)).toEqual(Object.keys(base));
    }
  });

  it("acquires and releases a real lock when node:fs reports EINTR from read, rename, and close", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "xflock-eintr-"));
    try {
      const lockPath = path.join(tmpDir, "x.lock");
      const heldPath = heldDir(lockPath);
      const real = {
        open: fs.openSync,
        read: fs.readSync,
        rename: fs.renameSync,
        close: fs.closeSync,
      };
      const lockFds = new Map<number, string>();
      const seen = { ownerRead: 0, publish: 0, retire: 0, close: 0 };

      vi.spyOn(fs, "openSync").mockImplementation((target, flags, mode) => {
        const fd = real.open(target, flags, mode);
        if (String(target).startsWith(tmpDir)) {
          lockFds.set(fd, path.basename(String(target)));
        }
        return fd;
      });
      vi.spyOn(fs, "readSync").mockImplementation((...args: Parameters<typeof real.read>) => {
        if (lockFds.get(args[0])?.startsWith("owner-")) {
          seen.ownerRead += 1;
          if (seen.ownerRead === 1) {
            throw interrupted();
          }
        }
        return real.read(...args);
      });
      vi.spyOn(fs, "renameSync").mockImplementation((src, dst) => {
        const step =
          String(dst) === heldPath ? "publish" : String(dst).includes("retire-") ? "retire" : null;
        if (step !== null) {
          seen[step] += 1;
          if (seen[step] === 1) {
            throw interrupted();
          }
        }
        real.rename(src, dst);
      });
      vi.spyOn(fs, "closeSync").mockImplementation((fd) => {
        real.close(fd); // A second close of the same descriptor fails here with EBADF.
        if (lockFds.delete(fd)) {
          seen.close += 1;
          throw interrupted();
        }
      });

      const held = acquireXflockSync(lockPath, { timeoutMs: 0 });
      expect(() => acquireXflockSync(lockPath, { timeoutMs: 0 })).toThrow(LockTimeoutError);
      expect(held.releaseSync()).toBe(true);

      expect(seen).toMatchObject({ publish: 3, retire: 2 });
      expect(seen.ownerRead).toBeGreaterThan(1);
      expect(seen.close).toBeGreaterThan(0);
      expect(lockFds.size).toBe(0);
      expect(entriesOf(lockPath)).toEqual([MARKER_FILE_NAME]);
      expect(cleanXflockSync(lockPath)).toBe(true);
      expect(entriesOf(tmpDir)).toEqual([]);
    } finally {
      vi.restoreAllMocks();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("applies the same rule to faults injected through createFaultRuntime", () => {
    let calls = 0;
    const rt = createFaultRuntime({
      fsOverrides: {
        rename() {
          calls += 1;
          throw calls === 1 ? interrupted() : makeErrnoError("ENOENT", "source gone");
        },
      },
    });
    try {
      expect(() => {
        rt.ops.fs.rename("a", "b");
      }).toThrow("source gone");
      expect(calls).toBe(2);
    } finally {
      rt.cleanup();
    }
  });
});
