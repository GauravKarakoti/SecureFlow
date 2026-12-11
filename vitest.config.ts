import { defineConfig } from "vitest/config";
import { FailedTestsReporter } from "./scripts/failed-tests-reporter.js";

export default defineConfig({
  test: {
    reporters: ["default", new FailedTestsReporter()],
    server: {
      deps: {
        inline: ["genkitx-groq"],
      },
    },
    globals: true,
    environment: "node",
    include: [
      "*.test.ts",
      "src/**/*.test.ts",
      "src/**/*.test.tsx",
      "packages/**/*.test.ts",
      "tests/**/*.test.ts",
      "scripts/**/*.test.ts",
    ],
    exclude: [
      "**/node_modules/**",
      "**/dist/**",
      ...(process.env.npm_lifecycle_event === "test:redteam" || process.env.REDTEAM === "true"
        ? []
        : ["**/*.redteam.test.ts", "**/*.redteam.test.tsx"]),
    ],
    setupFiles: ["./vitest.setup.ts"],
    testTimeout: 20000,
    coverage: {
      provider: "v8",
      reporter: ["text", "lcov", "json-summary", "json", "html"],
      include: ["src/**/*.ts", "src/**/*.tsx"],
      exclude: [
        "src/**/*.test.ts",
        "src/**/*.test.tsx",
        "src/**/*.d.ts",
        "src/app/**",
        "src/components/**",
      ],
      thresholds: {
        lines: 78,
        functions: 80,
        branches: 70,
        statements: 78,
      },
    },
  },
  resolve: {
    dedupe: ["react", "react-dom"],
    alias: [
      { find: /^react$/, replacement: import.meta.dirname + "/node_modules/react" },
      { find: /^react\/(.*)$/, replacement: import.meta.dirname + "/node_modules/react/$1" },
      { find: /^react-dom$/, replacement: import.meta.dirname + "/node_modules/react-dom" },
      {
        find: /^react-dom\/(.*)$/,
        replacement: import.meta.dirname + "/node_modules/react-dom/$1",
      },
      { find: "@", replacement: import.meta.dirname + "/src" },
      { find: "__mocks__", replacement: import.meta.dirname + "/__mocks__" },
      { find: "k6/crypto", replacement: import.meta.dirname + "/__mocks__/k6/crypto.ts" },
      { find: "@armoriq/sdk", replacement: import.meta.dirname + "/__mocks__/@armoriq/sdk.ts" },
      { find: "next/server", replacement: import.meta.dirname + "/__mocks__/next/server.ts" },
      { find: "next/headers", replacement: import.meta.dirname + "/__mocks__/next/headers.ts" },
      {
        find: "next/navigation",
        replacement: import.meta.dirname + "/__mocks__/next/navigation.ts",
      },
      { find: "next/cache", replacement: import.meta.dirname + "/__mocks__/next/cache.ts" },
      { find: "next/link", replacement: import.meta.dirname + "/__mocks__/next/link.tsx" },
      { find: "recharts", replacement: import.meta.dirname + "/__mocks__/recharts.tsx" },
      {
        find: "next-auth/providers/github",
        replacement: import.meta.dirname + "/__mocks__/next-auth/providers/github.ts",
      },
      {
        find: "next-auth/react",
        replacement: import.meta.dirname + "/__mocks__/next-auth/index.ts",
      },
      {
        find: /^next-auth$/,
        replacement: import.meta.dirname + "/__mocks__/next-auth/index.ts",
      },
      {
        find: "secureflow-cli/contracts",
        replacement: import.meta.dirname + "/packages/cli/src/contracts/index.ts",
      },
    ],
  },
});
