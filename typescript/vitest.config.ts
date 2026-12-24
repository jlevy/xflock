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
      thresholds: {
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
