import js from "@eslint/js";
import prettier from "eslint-config-prettier";
import tseslint from "typescript-eslint";

const tsFiles = ["**/*.{ts,tsx,mts,cts}"];
const jsFiles = ["**/*.{js,jsx,mjs,cjs}"];
const allSourceFiles = ["**/*.{ts,tsx,mts,cts,js,jsx,mjs,cjs}"];

const nodeGlobals = {
  AbortController: "readonly",
  AbortSignal: "readonly",
  Atomics: "readonly",
  Buffer: "readonly",
  DOMException: "readonly",
  Int32Array: "readonly",
  SharedArrayBuffer: "readonly",
  TextDecoder: "readonly",
  TextEncoder: "readonly",
  URL: "readonly",
  clearTimeout: "readonly",
  console: "readonly",
  performance: "readonly",
  process: "readonly",
  queueMicrotask: "readonly",
  setImmediate: "readonly",
  setTimeout: "readonly",
};

const projectServiceOptions = {
  allowDefaultProject: [
    "*.mjs",
    "*.js",
    "*.mts",
    "__contract_probe__.*",
    "scripts/*.mjs",
    "tests/*.mjs",
  ],
};

const strictTypedTs = tseslint.configs.strictTypeChecked.map((cfg) => ({
  ...cfg,
  files: tsFiles,
}));

const stylisticTypedTs = tseslint.configs.stylisticTypeChecked.map((cfg) => ({
  ...cfg,
  files: tsFiles,
}));

export default [
  {
    ignores: ["dist/**", "coverage/**", "node_modules/**"],
  },
  js.configs.recommended,
  ...strictTypedTs,
  ...stylisticTypedTs,
  {
    files: tsFiles,
    languageOptions: {
      parserOptions: {
        projectService: projectServiceOptions,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  {
    files: jsFiles,
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: "module",
      globals: nodeGlobals,
      parser: tseslint.parser,
      parserOptions: {
        projectService: projectServiceOptions,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: {
      "@typescript-eslint": tseslint.plugin,
    },
  },

  // eslint-config-prettier must run BEFORE explicit floor rules so it never disables `curly`.
  prettier,

  // Explicit quality floor rules across all TS and JS extensions.
  {
    files: allSourceFiles,
    rules: {
      curly: ["error", "all"],
      "@typescript-eslint/no-floating-promises": "error",
      "@typescript-eslint/no-misused-promises": "error",
      "@typescript-eslint/await-thenable": "error",
      "@typescript-eslint/no-unused-vars": [
        "error",
        {
          argsIgnorePattern: "^_",
          varsIgnorePattern: "^_",
          caughtErrorsIgnorePattern: "^_",
        },
      ],
    },
  },
  {
    files: tsFiles,
    rules: {
      "@typescript-eslint/consistent-type-imports": [
        "error",
        { prefer: "type-imports", fixStyle: "inline-type-imports" },
      ],
      "@typescript-eslint/restrict-template-expressions": [
        "error",
        { allowNumber: true, allowBoolean: true },
      ],
      "@typescript-eslint/no-non-null-assertion": "off",
    },
  },

  // Strict 4-layer acyclic module DAG enforcement in src/.
  {
    files: ["src/protocol.ts"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          paths: [
            { name: "./fs.js", message: "Layer 0 (protocol) must not import Layer 1 (fs)." },
            {
              name: "./liveness.js",
              message: "Layer 0 (protocol) must not import Layer 2 (liveness).",
            },
            {
              name: "./locking.js",
              message: "Layer 0 (protocol) must not import Layer 3 (locking).",
            },
            { name: "./index.js", message: "Layer 0 (protocol) must not import index." },
          ],
        },
      ],
    },
  },
  {
    files: ["src/fs.ts"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          paths: [
            {
              name: "./liveness.js",
              message: "Layer 1 (fs) must not import Layer 2 (liveness).",
            },
            {
              name: "./locking.js",
              message: "Layer 1 (fs) must not import Layer 3 (locking).",
            },
            { name: "./index.js", message: "Layer 1 (fs) must not import index." },
          ],
        },
      ],
    },
  },
  {
    files: ["src/liveness.ts"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          paths: [
            {
              name: "./locking.js",
              message: "Layer 2 (liveness) must not import Layer 3 (locking).",
            },
            { name: "./index.js", message: "Layer 2 (liveness) must not import index." },
          ],
        },
      ],
    },
  },
  {
    files: ["src/locking.ts"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          paths: [{ name: "./index.js", message: "Layer 3 (locking) must not import index." }],
        },
      ],
    },
  },
];
