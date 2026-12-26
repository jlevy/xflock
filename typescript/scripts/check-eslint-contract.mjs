#!/usr/bin/env node
/**
 * Negative-probe contract test proving ESLint's quality floor (`curly` and
 * `@typescript-eslint/no-floating-promises`) actually fires across `.ts`, `.mts`,
 * `.js`, and `.mjs` files and was not silently neutralized by `eslint-config-prettier`
 * or narrow file globs.
 */

import path from "node:path";
import { fileURLToPath } from "node:url";
import { ESLint } from "eslint";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const PROBES = [
  {
    label: "TypeScript (.ts)",
    filePath: path.join(ROOT, "__contract_probe__.ts"),
    curlyCode: "export function f(x: boolean): number {\n  if (x) return 1;\n  return 0;\n}\n",
    floatingPromiseCode:
      "async function work(): Promise<void> {}\nexport function f(): void {\n  work();\n}\n",
  },
  {
    label: "TypeScript ESM (.mts)",
    filePath: path.join(ROOT, "__contract_probe__.mts"),
    curlyCode: "export function f(x: boolean): number {\n  if (x) return 1;\n  return 0;\n}\n",
    floatingPromiseCode:
      "async function work(): Promise<void> {}\nexport function f(): void {\n  work();\n}\n",
  },
  {
    label: "JavaScript (.js)",
    filePath: path.join(ROOT, "__contract_probe__.js"),
    curlyCode: "export function f(x) {\n  if (x) return 1;\n  return 0;\n}\n",
    floatingPromiseCode: "async function work() {}\nexport function f() {\n  work();\n}\n",
  },
  {
    label: "JavaScript ESM (.mjs)",
    filePath: path.join(ROOT, "__contract_probe__.mjs"),
    curlyCode: "export function f(x) {\n  if (x) return 1;\n  return 0;\n}\n",
    floatingPromiseCode: "async function work() {}\nexport function f() {\n  work();\n}\n",
  },
];

async function assertRuleFires(eslint, label, filePath, code, expectedRuleId) {
  const results = await eslint.lintText(code, { filePath });
  const messages = results.flatMap((r) => r.messages);
  const fatal = messages.filter((m) => m.fatal);
  if (fatal.length > 0) {
    throw new Error(
      `${label} (${expectedRuleId}): fatal parser error: ${fatal.map((m) => m.message).join("; ")}`,
    );
  }
  const matched = messages.filter((m) => m.ruleId === expectedRuleId && m.severity === 2);
  if (matched.length === 0) {
    throw new Error(
      `${label}: expected error from ${expectedRuleId}, got: ${JSON.stringify(
        messages.map((m) => ({ ruleId: m.ruleId, severity: m.severity, message: m.message })),
      )}`,
    );
  }
}

async function main() {
  const eslint = new ESLint({ cwd: ROOT });
  for (const probe of PROBES) {
    await assertRuleFires(eslint, probe.label, probe.filePath, probe.curlyCode, "curly");
    await assertRuleFires(
      eslint,
      probe.label,
      probe.filePath,
      probe.floatingPromiseCode,
      "@typescript-eslint/no-floating-promises",
    );
  }
  console.log(
    `OK: ESLint contract verified (curly + no-floating-promises) across ${PROBES.length} extensions (.ts, .mts, .js, .mjs).`,
  );
}

main().catch((err) => {
  console.error(`FAIL: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
