import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { getErrnoCode, isErrnoError, makeErrnoError } from "../src/fs.js";
import { acquireXflockSyncWithOps } from "../src/locking.js";
import { createFaultRuntime } from "./fault_helpers.js";

/** The error of `node:fs` for an errno that libuv does not know. */
function unnamedErrno(errno: number): Error {
  const code = `Unknown system error -${errno}`;
  return Object.assign(new Error(`${code}: ${code}, mkdir`), { code, errno: -errno });
}

describe("codes of file-system errors", () => {
  it("have the name of an errno that libuv reports as text", () => {
    // Windows has none of these errnos.
    if (process.platform !== "win32") {
      expect(getErrnoCode(unnamedErrno(os.constants.errno.ESTALE))).toBe("ESTALE");
      expect(getErrnoCode(unnamedErrno(os.constants.errno.EDQUOT))).toBe("EDQUOT");
    }
    expect(getErrnoCode(unnamedErrno(99_999))).toBe("Unknown system error -99999");
    expect(getErrnoCode(makeErrnoError("ENOENT", "gone"))).toBe("ENOENT");
    expect(getErrnoCode(new Error("no code"))).toBeUndefined();
  });

  it("do not include the codes that Node gives to programming errors and aborts", () => {
    const thrownBy = (body: () => void): unknown => {
      try {
        body();
      } catch (err) {
        return err;
      }
      return undefined;
    };
    const nulInPath = thrownBy(() => fs.statSync("a\0b"));
    expect(nulInPath).toMatchObject({ code: "ERR_INVALID_ARG_VALUE" });
    expect(isErrnoError(nulInPath)).toBe(false);
    for (const code of ["ERR_INVALID_ARG_TYPE", "ERR_INVALID_ARG_VALUE", "ABORT_ERR", ""]) {
      expect(isErrnoError(makeErrnoError(code, "not from the file system")), code).toBe(false);
    }
    expect(isErrnoError(new Error("no code"))).toBe(false);

    expect(isErrnoError(thrownBy(() => fs.statSync("does-not-exist")))).toBe(true);
    for (const code of ["ENOENT", "E2BIG", "UNKNOWN", "Unknown system error -99999"]) {
      expect(isErrnoError(makeErrnoError(code, "from the file system")), code).toBe(true);
    }
    expect(isErrnoError(unnamedErrno(116))).toBe(true);
    expect(isErrnoError(Object.assign(new Error("Win32"), { winerror: 5 }))).toBe(true);
  });

  it("let an acquisition outlast one ESTALE as node:fs reports it", () => {
    if (process.platform === "win32") {
      return;
    }
    let failures = 0;
    const rt = createFaultRuntime({
      fsOverrides: (base) => ({
        mkdir(p, mode, recursive) {
          if (path.basename(p).startsWith("stage-") && failures === 0) {
            failures += 1;
            throw unnamedErrno(os.constants.errno.ESTALE);
          }
          base.mkdir(p, mode, recursive);
        },
      }),
    });
    try {
      const options = { timeoutMs: 1000, fsync: false };
      const lock = acquireXflockSyncWithOps(path.join(rt.rootDir, "x.lock"), options, rt.ops);
      expect(failures).toBe(1);
      expect(lock.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  });
});
