import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    testTimeout: 30_000,
    coverage: {
      provider: "v8",
      reporter: ["text", "text-summary", "json-summary"],
      reportsDirectory: "./coverage",
      include: ["src/**/*.ts"],
      exclude: ["**/*.d.ts", "tests/**", "scripts/**", "dist/**", "node_modules/**"],
      // Every CI system has to reach these. Windows covers the least of src/fs.ts.
      thresholds: {
        "src/fs.ts": {
          lines: 88,
          branches: 84,
        },
        "src/liveness.ts": {
          lines: 95,
          branches: 89,
        },
        "src/protocol.ts": {
          lines: 90,
          branches: 80,
        },
        "src/locking.ts": {
          lines: 90,
          branches: 80,
        },
      },
    },
  },
});
