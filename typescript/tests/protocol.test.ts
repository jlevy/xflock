import { describe, expect, it } from "vitest";

import { parseOwnerRecord, parseOwnerRecordWithDetail } from "../src/protocol.js";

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
