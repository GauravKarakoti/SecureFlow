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
    expect(verifySecretCandidate("[REDACTED]").classification).toBe("PLACEHOLDER");
    expect(verifySecretCandidate("   ").classification).toBe("PLACEHOLDER");
    expect(
      verifySecretCandidate("my_dev_secret_value", { customPlaceholders: ["", "DEV_SECRET"] })
        .classification,
    ).toBe("PLACEHOLDER");
    expect(verifySecretCandidate("example_token_123456789").classification).toBe("PLACEHOLDER");
    expect(computeShannonEntropy("")).toBe(0);
    expect(computeShannonEntropy("aaaaaaaaaa")).toBe(0);
    expect(computeShannonEntropy("abcd")).toBe(2);
  });

  it("identifies all supported provider token formats and boundary lengths", () => {
    expect(verifySecretCandidate("github_pat_1234567890abcdefghijklmnop").providerFormat).toBe(
      "GITHUB_FINE_GRAINED_PAT",
    );
    expect(verifySecretCandidate("AKIAIOSFODNN7EXAMPLE").providerFormat).toBe("AWS_ACCESS_KEY_ID");
    expect(verifySecretCandidate("sk_live_abcdefghijklmnop123").providerFormat).toBe(
      "STRIPE_LIVE_KEY",
    );
    expect(verifySecretCandidate("rk_live_abcdefghijklmnop123").providerFormat).toBe(
      "STRIPE_LIVE_KEY",
    );
    expect(verifySecretCandidate("-----BEGIN RSA PRIVATE KEY-----\nabc").providerFormat).toBe(
      "PEM_PRIVATE_KEY",
    );

    // Mask preview boundaries (<= 8 chars vs > 8 chars)
    const shortSecret = verifySecretCandidate("12345678");
    expect(shortSecret.maskedPreview).toBe("12...78");
    expect(shortSecret.classification).toBe("LIKELY_SECRET");

    const mediumSecret = verifySecretCandidate("123456789");
    expect(mediumSecret.maskedPreview).toBe("1234...6789");
    expect(mediumSecret.classification).toBe("LIKELY_SECRET");

    // 15 high-entropy chars (< 16) -> LIKELY_SECRET, 16 high-entropy chars (>= 16) -> CONFIRMED_SECRET
    expect(verifySecretCandidate("AbCdEfGhIjKlMnO").classification).toBe("LIKELY_SECRET");
    const highEntropy16 = verifySecretCandidate("Ab1!Cd2@Ef3#Gh4$");
    expect(highEntropy16.classification).toBe("CONFIRMED_SECRET");
    expect(highEntropy16.entropy).toBeGreaterThanOrEqual(3.5);
  });

  it("identifies valid BIP-39 mnemonics, Bitcoin WIFs, and Ethereum keys (#2852)", () => {
    const btcWif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
    const ethKey = "0x" + "7d4c9a1b2e3f405162738495a6b7c8d9e0f102132435465768798a9bacbdcedf";
    const bip39 =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    expect(verifySecretCandidate(btcWif).providerFormat).toBe("BITCOIN_WIF_KEY");
    expect(verifySecretCandidate(ethKey).providerFormat).toBe("ETHEREUM_PRIVATE_KEY");
    expect(verifySecretCandidate(bip39).providerFormat).toBe("BIP39_SEED_PHRASE");
    expect(verifySecretCandidate(ethKey, { customPlaceholders: [ethKey] }).classification).toBe(
      "PLACEHOLDER",
    );
  });
});
