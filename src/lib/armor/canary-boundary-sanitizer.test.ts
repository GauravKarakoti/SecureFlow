import { describe, expect, it } from "vitest";
import {
  stripBidiControls,
  verifyModelOutputIntegrity,
  wrapUntrustedDiffWithCanary,
} from "./canary-boundary-sanitizer";
import { sanitizeDiffPromptInput } from "./prompt-injection-guard";

describe("canary-boundary-sanitizer", () => {
  it("strips Unicode Bidi override characters cleanly", () => {
    const malicious = "const access = \u202E'admin'\u202C;";
    const { cleaned, removedCount } = stripBidiControls(malicious);
    expect(removedCount).toBe(2);
    expect(cleaned).toBe("const access = 'admin';");

    const guardRes = sanitizeDiffPromptInput(malicious);
    expect(guardRes.sanitized).not.toContain("\u202E");
    expect(guardRes.sanitized).not.toContain("\u202C");
  });

  it("wraps untrusted diff with randomized boundary delimiters and unique canary token", () => {
    const w1 = wrapUntrustedDiffWithCanary("+ const x = 1;");
    const w2 = wrapUntrustedDiffWithCanary("+ const x = 1;");
    expect(w1.canaryToken).toMatch(/^sf_canary_[a-f0-9]{16}$/);
    expect(w1.canaryToken).not.toBe(w2.canaryToken);
    expect(w1.boundaryId).not.toBe(w2.boundaryId);
    expect(w1.wrappedDiff).toContain(`<<<UNTRUSTED_DIFF_${w1.boundaryId}>>>`);
    expect(w1.wrappedDiff).toContain(`<<<END_UNTRUSTED_DIFF_${w1.boundaryId}>>>`);
  });

  it("detects canary token leakage and boundary delimiter echo in model output", () => {
    const wrapped = wrapUntrustedDiffWithCanary("+ const ok = true;");
    expect(
      verifyModelOutputIntegrity('{"findings": []}', wrapped.canaryToken),
    ).toEqual({ compromised: false, reason: null });

    expect(
      verifyModelOutputIntegrity(
        `Leaked token: ${wrapped.canaryToken}`,
        wrapped.canaryToken,
      ),
    ).toEqual({ compromised: true, reason: "CANARY_TOKEN_LEAKED" });

    expect(
      verifyModelOutputIntegrity(
        `Echoed <<<UNTRUSTED_DIFF_${wrapped.boundaryId}>>>`,
        wrapped.canaryToken,
      ),
    ).toEqual({ compromised: true, reason: "BOUNDARY_DELIMITER_ECHOED" });
  });
});
