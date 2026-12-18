import { describe, expect, it } from "vitest";
import { analyzeCryptoHardening } from "./crypto-hardening";

describe("crypto-hardening (#2689)", () => {
  it("flags weak hashes, ECB cipher mode, static IVs, and Math.random() tokens", () => {
    const findings = analyzeCryptoHardening([
      {
        filename: "src/security/legacy.ts",
        patch: [
          "@@ -1,1 +1,5 @@",
          "+const digest = crypto.createHash('md5').update(data).digest('hex');",
          "+const c1 = crypto.createCipheriv('aes-256-ecb', key, Buffer.alloc(16, 0));",
          "+const token = Math.random().toString(36).slice(2);",
        ].join("\n"),
      },
    ]);

    expect(findings.map((f) => f.ruleId)).toEqual([
      "CRYPTO_WEAK_HASH",
      "CRYPTO_INSECURE_CIPHER_MODE",
      "CRYPTO_STATIC_IV",
      "CRYPTO_INSECURE_RANDOM",
    ]);
    expect(findings.map((f) => f.cwe)).toEqual(["CWE-327", "CWE-327", "CWE-329", "CWE-338"]);
  });

  it("allows aes-256-gcm with randomBytes IV and sha256", () => {
    const findings = analyzeCryptoHardening([
      {
        filename: "src/security/modern.ts",
        patch: [
          "@@ -1,1 +1,4 @@",
          "+const digest = crypto.createHash('sha256').update(data).digest('hex');",
          "+const iv = crypto.randomBytes(12);",
          "+const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);",
        ].join("\n"),
      },
    ]);
    expect(findings).toEqual([]);
  });
});
