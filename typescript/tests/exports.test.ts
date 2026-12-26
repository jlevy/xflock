import fs from "node:fs";
import path from "node:path";

import { expect, it } from "vitest";

const TS_ROOT = path.resolve(import.meta.dirname, "..");

function sources(dir: string): [string, string][] {
  return fs
    .readdirSync(path.join(TS_ROOT, dir))
    .filter((name) => name.endsWith(".ts"))
    .map((name) => [`${dir}/${name}`, fs.readFileSync(path.join(TS_ROOT, dir, name), "utf8")]);
}

it("every name that a module of src/ exports is used in another file", () => {
  const files = [...sources("src"), ...sources("tests")];
  const unused: string[] = [];
  let count = 0;
  for (const [file, text] of files) {
    if (!file.startsWith("src/") || file === "src/index.ts") {
      continue;
    }
    const exported = text.matchAll(
      /^export (?:async )?(?:const|let|class|interface|type|enum|function\*?) (\w+)/gm,
    );
    for (const [, name] of exported) {
      count += 1;
      const word = new RegExp(`\\b${name!}\\b`);
      if (!files.some(([other, otherText]) => other !== file && word.test(otherText))) {
        unused.push(`${file}: ${name!}`);
      }
    }
    // The pattern above would not see these forms.
    expect(text).not.toMatch(/^export (?:default|abstract|declare|\{|\*)/m);
  }
  expect(count).toBeGreaterThan(0);
  expect(unused).toEqual([]);
});
