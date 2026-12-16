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
