import { describe, expect, it } from "vitest";
import { computeShannonEntropy, verifySecretCandidate } from "./secret-verifier";

describe("secret-verifier (#2479)", () => {
  it("confirms provider-formatted tokens and masks previews without leaking raw values", () => {
    const ghToken = "ghp_1234567890abcdefghijklmnopqrstuvwx";
    const res = verifySecretCandidate(ghToken);
    expect(res.classification).toBe("CONFIRMED_SECRET");
    expect(res.providerFormat).toBe("GITHUB_TOKEN");
    expect(res.maskedPreview).toBe("ghp_...uvwx");
    expect(JSON.stringify(res)).not.toContain(ghToken);
  });

  it("classifies redacted strings and custom placeholders as PLACEHOLDER", () => {
    expect(verifySecretCandidate("ghp_abcd...wxyz").classification).toBe("PLACEHOLDER");
    expect(verifySecretCandidate("****MASKED****").classification).toBe("PLACEHOLDER");
    expect(
      verifySecretCandidate("my_dev_secret_value", { customPlaceholders: ["dev_secret"] })
        .classification,
    ).toBe("PLACEHOLDER");
    expect(computeShannonEntropy("aaaaaaaaaa")).toBe(0);
  });
});
