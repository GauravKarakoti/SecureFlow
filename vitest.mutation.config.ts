import { defineConfig } from "vitest/config";
import baseConfig from "./vitest.config";

/**
 * Targeted Vitest configuration for Stryker mutation testing (#2660).
 * Overrides `test.include` instead of merging arrays so mutation runs only
 * execute unit suites covering the targeted scanner, masking, and policy modules.
 */
export default defineConfig({
  ...baseConfig,
  test: {
    ...baseConfig.test,
    include: [
      "src/lib/armor/secret-masking.test.ts",
      "src/lib/armor/secret-verifier.test.ts",
      "src/lib/armor/secret-entropy.test.ts",
      "src/lib/armor/iq.test.ts",
      "src/lib/armor/iq.severity.test.ts",
      "src/lib/armor/iq.path-gate.test.ts",
      "src/lib/armor/signing-key.test.ts",
      "src/lib/scanner/breakglass-override.test.ts",
      "src/lib/scanner/critical-verification.test.ts",
      "src/lib/scanner/finding-dedup.test.ts",
      "src/lib/scanner/ignore-config.test.ts",
    ],
  },
});
