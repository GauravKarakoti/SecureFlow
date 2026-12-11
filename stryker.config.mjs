/**
 * Stryker mutation testing configuration (#2660).
 *
 * Scoped strictly to security-critical scanner, secret masking, and
 * blocking-decision modules so mutation runs stay fast and actionable.
 *
 * @type {import('@stryker-mutator/api/core').PartialStrykerOptions}
 */
const config = {
  packageManager: "npm",
  testRunner: "vitest",
  plugins: ["@stryker-mutator/vitest-runner"],
  coverageAnalysis: "perTest",
  vitest: {
    configFile: "vitest.mutation.config.ts",
    related: true,
  },
  mutate: [
    "src/lib/armor/secret-masking.ts",
    "src/lib/armor/secret-verifier.ts",
    "src/lib/armor/secret-entropy.ts",
    "src/lib/armor/iq.ts",
    "src/lib/scanner/breakglass-override.ts",
    "src/lib/scanner/critical-verification.ts",
    "src/lib/scanner/finding-dedup.ts",
    "src/lib/scanner/ignore-config.ts",
  ],
  reporters: ["progress", "clear-text", "html", "json"],
  htmlReporter: {
    fileName: "reports/mutation/mutation.html",
  },
  jsonReporter: {
    fileName: "reports/mutation/mutation.json",
  },
  thresholds: {
    high: 80,
    low: 70,
    break: 70,
  },
  timeoutMS: 10000,
  timeoutFactor: 2.5,
  disableTypeChecks: true,
  ignoreStatic: true,
};

export default config;
