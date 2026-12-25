import fs from "node:fs";
import os from "node:os";

import { describe, expect, it } from "vitest";

import { defaultRuntimeOps, statfsTypeToMagic } from "../src/fs.js";
import { LINUX_LOCAL_FS_MAGICS, LINUX_SMB_FS_MAGICS } from "../src/protocol.js";

describe("file system magic numbers from statfs", () => {
  it("are the low 32 bits of a type that 32-bit Linux extends with its sign", () => {
    // A double, which `statfsSync` returns by default, has no room for the low bits of the second.
    for (const type of [0xff53_4d42n, 0xffff_ffff_ff53_4d42n, 0xff53_4d42n - (1n << 32n)]) {
      expect(statfsTypeToMagic(type)).toBe(0xff53_4d42);
      expect(LINUX_SMB_FS_MAGICS.has(statfsTypeToMagic(type))).toBe(true);
    }
    expect(LINUX_LOCAL_FS_MAGICS.has(statfsTypeToMagic(0xffff_ffff_9123_683en))).toBe(true);
    expect(statfsTypeToMagic(0xef53n)).toBe(0xef53);
  });

  it("agree with node:fs on this machine", () => {
    const dir = os.tmpdir();
    const expected = process.platform === "linux" ? fs.statfsSync(dir).type >>> 0 : null;
    expect(defaultRuntimeOps.fs.statfsMagic(dir)).toBe(expected);
    expect(defaultRuntimeOps.fs.statfsMagic(`${dir}/does-not-exist`)).toBeNull();
  });
});
