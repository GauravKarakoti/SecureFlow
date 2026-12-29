import { describe, expect, it } from "vitest";
import { validateOperatorCodename } from "./normalize";
import { validateOnboardingCodename } from "../actions/onboarding";

describe("reserved-codename-guard", () => {
  it("blocks Cyrillic homoglyph and leetspeak reserved handle spoofing", () => {
    // Cyrillic 'а' (\u0430) + 'dmin'
    const cyrillicAdmin = validateOperatorCodename("\u0430dmin");
    expect(cyrillicAdmin).toEqual({ valid: false, reason: "RESERVED_HANDLE_BLOCKED" });

    // Leetspeak 'securefl0w'
    const leetSf = validateOperatorCodename("securefl0w");
    expect(leetSf).toEqual({ valid: false, reason: "RESERVED_HANDLE_BLOCKED" });

    // Short handle
    expect(validateOperatorCodename("a")).toEqual({ valid: false, reason: "INVALID_LENGTH" });
  });

  it("resolves collisions with deterministic available suggestions via onboarding action", async () => {
    const taken = await validateOnboardingCodename("Tokyo Two", ["tokyotwo", "tokyotwo1"]);
    expect(taken.valid).toBe(false);
    expect(taken.reason).toBe("CODENAME_TAKEN");
    expect(taken.suggestion).toBe("Tokyo Two-2");

    const ok = await validateOnboardingCodename("berlin-01", ["tokyotwo"]);
    expect(ok).toEqual({ valid: true, canonical: "Berlin-01" });
  });
});
