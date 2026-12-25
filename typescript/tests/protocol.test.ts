import { describe, expect, it } from "vitest";

import {
  isValidLockName,
  locktmpDir,
  normalizeWindowsMachineId,
  parseLinuxProcStat,
} from "../src/protocol.js";

function utf8(text: string): Uint8Array {
  return Buffer.from(text, "utf8");
}

describe("lock names (XF-NAM-02)", () => {
  it("accepts leading-dot names and rejects trailing dots, .locktmp suffixes, and DOS devices", () => {
    for (const accepted of [
      ".xflock",
      ".app.lock",
      ".cache.lock",
      ".NUL",
      ".con.lock",
      "..a",
      ".a-b_c",
      "locktmp",
      ".app.locktmp.bak",
    ]) {
      expect(isValidLockName(accepted), accepted).toBe(true);
    }
    for (const rejected of [
      ".",
      "..",
      "...",
      ".foo.",
      ".locktmp",
      ".LOCKTMP",
      ".foo.locktmp",
      ".foo.LOCKTMP",
      "foo.locktmp",
      "foo.LockTmp",
      "-app.lock",
      "NUL.lock",
      "COM1.lock",
    ]) {
      expect(isValidLockName(rejected), rejected).toBe(false);
    }
    expect(locktmpDir("/tmp/.app.lock", false)).toBe("/tmp/..app.lock.locktmp");
    expect(locktmpDir("/tmp/..a", false)).toBe("/tmp/...a.locktmp");
    expect(locktmpDir("C:\\dir\\.app.lock", true)).toBe("C:\\dir\\..app.lock.locktmp");
  });
});

describe("machine identifiers (XF-LIV-01)", () => {
  it("treats a MachineGuid that is not valid Unicode as unavailable", () => {
    expect(normalizeWindowsMachineId(" 1a2b-3c\0")).toEqual(utf8("1a2b-3c"));
    expect(normalizeWindowsMachineId("1a2b\u{1f600}")).toEqual(utf8("1a2b\u{1f600}"));
    for (const unavailable of ["", "\0", "1a2b\ud800", "\udc00", "\udc00\ud800"]) {
      expect(normalizeWindowsMachineId(unavailable), JSON.stringify(unavailable)).toBeNull();
    }
  });
});

describe("start times in /proc/<pid>/stat (XF-LIV-04)", () => {
  it("unrepresentable_linux_start_time_is_alive_without_a_start_time", () => {
    const statLine = (startTime: string): string =>
      `42 (sleep) ${["S", ...Array<string>(18).fill("0"), startTime].join(" ")}`;
    expect(parseLinuxProcStat(statLine("500"))).toEqual({ alive: true, start: 500 });
    const huge = statLine(`1${"0".repeat(400)}`);
    expect(parseLinuxProcStat(huge)).toEqual({ alive: true, start: null });
  });
});
