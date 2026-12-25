import { describe, expect, it } from "vitest";

import { bootIdsMatch, normalizeWindowsMachineId, parseLinuxProcStat } from "../src/protocol.js";

function utf8(text: string): Uint8Array {
  return Buffer.from(text, "utf8");
}

describe("boot and machine identifiers (XF-LIV-01)", () => {
  it("matches boot:<seconds> within 5 s only if both values are exact ASCII digits", () => {
    const max15 = 999_999_999_999_999;
    for (const near of ["boot:95", "boot:100", "boot:105"]) {
      expect(bootIdsMatch(near, "boot:100"), near).toBe(true);
      expect(bootIdsMatch("boot:100", near), near).toBe(true);
    }
    expect(bootIdsMatch(`boot:${max15 - 5}`, `boot:${max15}`)).toBe(true);
    expect(bootIdsMatch("boot:0", "boot:5")).toBe(true);
    for (const other of [
      "boot:94",
      "boot:106",
      "boot:+100",
      "boot:-100",
      "boot: 100",
      "boot:100 ",
      "boot:100\n",
      "boot:1_00",
      "boot:0100",
      "boot:\u0661\u0660\u0660",
      "boot:100.0",
      "boot:",
      "100",
    ]) {
      expect(bootIdsMatch(other, "boot:100"), JSON.stringify(other)).toBe(false);
      expect(bootIdsMatch("boot:100", other), JSON.stringify(other)).toBe(false);
    }
    expect(bootIdsMatch("boot:-0", "boot:0")).toBe(false);
    // 16 digits exceed the grammar, also for the smallest difference.
    expect(bootIdsMatch(`boot:${max15 + 1}`, `boot:${max15}`)).toBe(false);
    expect(bootIdsMatch(`boot:${max15 + 1}`, `boot:${max15 + 2}`)).toBe(false);
    // Identical strings match, whatever they contain.
    expect(bootIdsMatch("boot:+100", "boot:+100")).toBe(true);
  });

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
    expect(parseLinuxProcStat(statLine("500"), 100, 1000)).toEqual({
      alive: true,
      createTime: 1005,
      startTicks: 500n,
    });
    const huge = statLine(`1${"0".repeat(400)}`);
    for (const parsed of [
      parseLinuxProcStat(huge, 100, 1000),
      // The probe of an owner that recorded `start_ticks` does not ask for a creation time.
      parseLinuxProcStat(huge, 0, null),
    ]) {
      expect(parsed).toEqual({ alive: true, createTime: null, startTicks: null });
    }
  });
});
