import { describe, expect, it } from "vitest";
import { classifySecretCandidate, computeShannonEntropy } from "./secret-entropy";
import { sanitizeScannerSecretFindings } from "./scanner";

describe("Secret Entropy & False-Positive Context Filter (#2375)", () => {
  it("computes Shannon entropy accurately for low vs high entropy tokens", () => {
    expect(computeShannonEntropy("aaaaaaaaaaaa")).toBe(0);
    expect(computeShannonEntropy("ghp_9xK2mPqR7vLw4zN8tB5cY1aD3fE6hJ0k")).toBeGreaterThan(4.2);
  });

  it("classifies placeholders, test fixtures, low entropy, and real secrets", () => {
    expect(
      classifySecretCandidate({
        candidate: "your_api_key_here_12345",
        fileLocation: "src/config.ts",
      }).verdict,
    ).toBe("PLACEHOLDER_PATTERN");

    expect(
      classifySecretCandidate({
        candidate: "ghp_9xK2mPqR7vLw4zN8tB5cY1aD3fE6hJ0k",
        fileLocation: "tests/auth.test.ts",
      }).verdict,
    ).toBe("TEST_FIXTURE_CONTEXT");

    expect(
      classifySecretCandidate({
        candidate: "abcabcabcabc",
        fileLocation: "src/auth.ts",
      }).verdict,
    ).toBe("LOW_ENTROPY");

    expect(
      classifySecretCandidate({
        candidate: "ghp_9xK2mPqR7vLw4zN8tB5cY1aD3fE6hJ0k",
        fileLocation: "src/auth.ts",
      }),
    ).toMatchObject({
      verdict: "REAL_SECRET_CANDIDATE",
      isLikelyFalsePositive: false,
    });
  });

  it("filters noisy secret findings via scanner.ts integration while preserving real & non-secret findings", () => {
    const res = sanitizeScannerSecretFindings([
      {
        type: "SECRET",
        codeSnippet: 'const apiKey = "changeme_placeholder_value";',
        fileLocation: "src/env.ts",
      },
      {
        type: "SECRET",
        codeSnippet: 'const token = "tok_prod_9xK2mPqR7vLw4zN8tB5cY1aD3fE6hJ0k";',
        fileLocation: "src/stripe.ts",
      },
      {
        type: "SQL_INJECTION",
        codeSnippet: "db.query(userInput);",
        fileLocation: "src/db.ts",
      },
    ]);

    expect(res.filtered).toHaveLength(1);
    expect(res.kept).toHaveLength(2);
    expect(res.kept.map((f) => f.fileLocation)).toEqual(["src/stripe.ts", "src/db.ts"]);
  });
});
