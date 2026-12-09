import { defineConfig } from "vitest/config";
import { FailedTestsReporter } from "../../scripts/failed-tests-reporter.js";

export default defineConfig({
  css: { postcss: { plugins: [] } },
  test: {
    include: ["src/**/*.test.ts"],
    reporters: ["default", new FailedTestsReporter()],
    coverage: {
      provider: "v8",
      reporter: ["text", "lcov", "json-summary", "json"],
      reportsDirectory: "./coverage",
      include: ["src/**/*.ts"],
      exclude: ["src/**/*.test.ts", "src/**/*.d.ts"],
      thresholds: {
        lines: 82,
        functions: 85,
        branches: 73,
        statements: 82,
      },
    },
  },
});
