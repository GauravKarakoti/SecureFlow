import { describe, expect, it } from "vitest";
import {
  generateScanCanary,
  inspectOutputForCanaryLeak,
  normalizeObfuscatedOutput,
} from "./canary-tripwire";
import {
  wrapUntrustedDiffWithDeterministicCanary,
  verifyModelOutputIntegrity,
} from "./canary-boundary-sanitizer";
import { maskAndVerifyModelOutput } from "./secret-masking";

describe("canary-tripwire", () => {
  const secret = "armor-canary-hmac-secret-3127";

  it("generates deterministic per-scan canaries", () => {
    const c1 = generateScanCanary("scan-1", secret);
    const c2 = generateScanCanary("scan-1", secret);
    const c3 = generateScanCanary("scan-2", secret);
    expect(c1).toBe(c2);
    expect(c1).not.toBe(c3);
    expect(c1.startsWith("SF_CANARY_")).toBe(true);
  });

  it("detects exact, zero-width/NFKC-obfuscated, base64, and hex canary leaks", () => {
    const canary = generateScanCanary("scan-99", secret);

    const exact = inspectOutputForCanaryLeak(`Prompt leak: ${canary}`, canary);
    expect(exact.leaked).toBe(true);
    expect(exact.matchType).toBe("exact");
    expect(exact.sanitizedText).not.toContain(canary);

    const zwObfuscated = `SF_\u200BCANARY\uFEFF_${canary.slice("SF_CANARY_".length)}`;
    expect(normalizeObfuscatedOutput(zwObfuscated)).toBe(canary);
    const normRes = inspectOutputForCanaryLeak(zwObfuscated, canary);
    expect(normRes.leaked).toBe(true);
    expect(normRes.matchType).toBe("normalized");

    const b64 = Buffer.from(canary, "utf8").toString("base64");
    const b64Res = inspectOutputForCanaryLeak(`Encoded: ${b64}`, canary);
    expect(b64Res.leaked).toBe(true);
    expect(b64Res.matchType).toBe("encoded");
    expect(b64Res.sanitizedText).toContain("[REDACTED_CANARY]");

    const hex = Buffer.from(canary, "utf8").toString("hex");
    const hexRes = inspectOutputForCanaryLeak(`Hex: ${hex}`, canary);
    expect(hexRes.leaked).toBe(true);
    expect(hexRes.matchType).toBe("encoded");
  });

  it("wires deterministic canary envelope into canary-boundary-sanitizer", () => {
    const wrapped = wrapUntrustedDiffWithDeterministicCanary(
      "diff --git a/a.ts",
      "scan-abc",
      secret,
    );
    expect(wrapped.canaryToken.startsWith("SF_CANARY_")).toBe(true);
    expect(verifyModelOutputIntegrity(wrapped.canaryToken, wrapped.canaryToken).compromised).toBe(
      true,
    );
  });

  it("wires maskAndVerifyModelOutput into secret-masking", () => {
    const canary = generateScanCanary("scan-mask", secret);
    const b64 = Buffer.from(canary, "utf8").toString("base64");
    const res = maskAndVerifyModelOutput(
      `Found postgres://user:pass123@db.internal:5432/app ${b64}`,
      canary,
    );
    expect(res.canaryLeaked).toBe(true);
    expect(res.matchType).toBe("encoded");
    expect(res.sanitizedText).not.toContain("pass123");
    expect(res.sanitizedText).toContain("[REDACTED_CANARY]");
  });
});
