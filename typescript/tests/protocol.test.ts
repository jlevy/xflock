import { describe, expect, it } from "vitest";

import {
  bootIdsMatch,
  normalizeWindowsMachineId,
  parseLinuxProcStat,
  parseOwnerRecord,
  parseOwnerRecordWithDetail,
} from "../src/protocol.js";

const TOKEN = "20261223T193000Z-123456-abc123def456";
const FORMAT = '"format":"xflock/v1.0"';
const TOKEN_MEMBER = `"token":"${TOKEN}"`;
const OWNER = '"host":"worker-01","pid":42';

function utf8(text: string): Uint8Array {
  return Buffer.from(text, "utf8");
}

describe("owner record member names (XF-JSN-01)", () => {
  it("rejects a duplicate member name in any object at any depth", () => {
    const cases: readonly (readonly [string, boolean])[] = [
      // Every nesting level, including objects under an unknown key and inside an array.
      ['{"a":1,"a":2}', false],
      ['{"a":1,"a":1}', false],
      ['[{"a":1,"a":2}]', false],
      ['{"b":{"a":1,"a":2}}', false],
      // Names are compared after resolving escapes, by code point.
      ['{"pid":1,"p\\u0069d":2}', false],
      ['{"\\ud800":1,"\\ud800":2}', false],
      ['{"\\ud800":1,"\\ud801":2}', true],
      ['{"\u{1f600}":1,"\\ud83d\\ude00":2}', false],
      // No Unicode normalization and no case folding.
      ['{"\\u00e9":1,"e\\u0301":2}', true],
      ['{"a":1,"A":2}', true],
      // The same name in two different objects is not a duplicate.
      ['{"a":{"a":1},"b":{"a":1}}', true],
    ];
    for (const [ext, valid] of cases) {
      const raw = utf8(`{"format":"xflock/v1.1",${TOKEN_MEMBER},"owner":{${OWNER}},"ext":${ext}}`);
      expect(parseOwnerRecord(raw, TOKEN) !== null, ext).toBe(valid);
    }
  });

  it("reports a duplicate of a known member as malformed JSON, never by position", () => {
    const parse = (text: string) =>
      parseOwnerRecordWithDetail(utf8(text), { filenameToken: TOKEN });
    expect(parse(`{${FORMAT},${TOKEN_MEMBER},"owner":{${OWNER}}}`).info).not.toBeNull();
    for (const text of [
      `{${FORMAT},${TOKEN_MEMBER},${TOKEN_MEMBER},"owner":{${OWNER}}}`,
      `{"format":"xflock/v2.0",${FORMAT},${TOKEN_MEMBER},"owner":{${OWNER}}}`,
      `{${FORMAT},"format":"xflock/v2.0",${TOKEN_MEMBER},"owner":{${OWNER}}}`,
      `{${FORMAT},${TOKEN_MEMBER},"owner":{${OWNER},"pid":43}}`,
      `{${FORMAT},${TOKEN_MEMBER},"owner":{${OWNER}},"owner":{${OWNER}}}`,
      // An unknown key whose first value is nested to depth 129 and whose last value is not.
      `{${FORMAT},${TOKEN_MEMBER},"owner":{${OWNER}},"x":${"[".repeat(128)}${"]".repeat(128)},"x":0}`,
    ]) {
      // Not an "unsupported format", also when the repeated name is `format`.
      expect(parse(text), text.slice(0, 120)).toEqual({
        info: null,
        detail: "invalid owner record",
      });
    }
  });
});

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
