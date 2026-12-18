import { describe, expect, it } from "vitest";
import {
  classifySecretCandidate,
  computeShannonEntropy,
  filterNoisySecretFindings,
} from "./secret-entropy";
import { sanitizeScannerSecretFindings } from "./scanner";

describe("Secret Entropy & False-Positive Context Filter (#2375)", () => {
  it("computes Shannon entropy accurately for low vs high entropy tokens", () => {
    expect(computeShannonEntropy("")).toBe(0);
    expect(computeShannonEntropy("aaaaaaaaaaaa")).toBe(0);
    expect(computeShannonEntropy("abcd")).toBe(2);
    expect(computeShannonEntropy("ghp_9xK2mPqR7vLw4zN8tB5cY1aD3fE6hJ0k")).toBeGreaterThan(4.2);
  });

  it("enforces exact length, entropy, dummy, and path boundaries in classifySecretCandidate", () => {
    // length 9 (< 10) -> LOW_ENTROPY; length 10 (>= 10) with high entropy -> REAL_SECRET_CANDIDATE
    const len9 = classifySecretCandidate({ candidate: "Ab1Cd2Ef3", minEntropy: 3.0 });
    expect(len9.verdict).toBe("LOW_ENTROPY");
    expect(len9.isLikelyFalsePositive).toBe(true);

    const len10 = classifySecretCandidate({ candidate: " Ab1Cd2Ef3G ", minEntropy: 3.0 });
    expect(len10.verdict).toBe("REAL_SECRET_CANDIDATE");
    expect(len10.isLikelyFalsePositive).toBe(false);

    // Exact entropy === minEntropy must pass (kills < minEntropy -> <= minEntropy mutant)
    const tenUnique = classifySecretCandidate({
      candidate: "x9Km2Qp7Lz",
      minEntropy: computeShannonEntropy("x9Km2Qp7Lz"),
    });
    expect(tenUnique.verdict).toBe("REAL_SECRET_CANDIDATE");

    // Repeated / sequential patterns and test/doc file paths
    expect(classifySecretCandidate({ candidate: "zzzzzzzzzz" })).toMatchObject({
      verdict: "PLACEHOLDER_PATTERN",
      isLikelyFalsePositive: true,
    });
    expect(classifySecretCandidate({ candidate: "qwerty123456" })).toMatchObject({
      verdict: "PLACEHOLDER_PATTERN",
      isLikelyFalsePositive: true,
    });
    expect(
      classifySecretCandidate({
        candidate: "tok_prod_9xK2mPqR7vLw4zN8tB5c",
        fileLocation: "docs/guide.md",
      }),
    ).toMatchObject({
      verdict: "TEST_FIXTURE_CONTEXT",
      isLikelyFalsePositive: true,
    });
  });

  it("filters noisy secret findings with single-quoted or unquoted snippets directly", () => {
    const res = filterNoisySecretFindings([
      {
        type: "secret_leak",
        codeSnippet: "const k = '1234567890dummy';",
        fileLocation: "src/app.ts",
      },
      {
        type: "SECRET",
        codeSnippet: "ghp_9xK2mPqR7vLw4zN8tB5cY1aD3fE6hJ0k",
        fileLocation: "src/prod.ts",
      },
      {
        type: "XSS",
        codeSnippet: "placeholder_value_only",
        fileLocation: "src/ui.tsx",
      },
    ]);

    expect(res.filtered).toHaveLength(1);
    expect(res.kept).toHaveLength(2);
    expect(res.kept[0]?.fileLocation).toBe("src/prod.ts");
    expect(res.kept[1]?.type).toBe("XSS");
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
