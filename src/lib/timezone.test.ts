import { describe, expect, it } from "vitest";
import {
  AUTO_TIMEZONE,
  COMMON_TIMEZONES,
  getBrowserTimeZone,
  isValidTimeZone,
  normalizePreferredTimezone,
  resolveEffectiveTimeZone,
} from "./timezone";

describe("timezone utilities (#2590)", () => {
  it("validates IANA timezones and rejects invalid identifiers", () => {
    expect(isValidTimeZone("UTC")).toBe(true);
    expect(isValidTimeZone("Asia/Kolkata")).toBe(true);
    expect(isValidTimeZone("America/New_York")).toBe(true);
    expect(isValidTimeZone(AUTO_TIMEZONE)).toBe(true);

    expect(isValidTimeZone("")).toBe(false);
    expect(isValidTimeZone(null)).toBe(false);
    expect(isValidTimeZone("Mars/Olympus")).toBe(false);
    expect(isValidTimeZone("Invalid/Zone_123")).toBe(false);
  });

  it("normalizes empty, auto, and invalid preferences to null", () => {
    expect(normalizePreferredTimezone(null)).toBeNull();
    expect(normalizePreferredTimezone(undefined)).toBeNull();
    expect(normalizePreferredTimezone("")).toBeNull();
    expect(normalizePreferredTimezone("   ")).toBeNull();
    expect(normalizePreferredTimezone(AUTO_TIMEZONE)).toBeNull();
    expect(normalizePreferredTimezone("Mars/Olympus")).toBeNull();

    expect(normalizePreferredTimezone("  Europe/London  ")).toBe("Europe/London");
  });

  it("defaults effective timezone to browser timezone when preference is unset", () => {
    const browserTz = getBrowserTimeZone();
    expect(isValidTimeZone(browserTz)).toBe(true);
    expect(resolveEffectiveTimeZone(null)).toBe(browserTz);
    expect(resolveEffectiveTimeZone(AUTO_TIMEZONE)).toBe(browserTz);
    expect(resolveEffectiveTimeZone("Asia/Tokyo")).toBe("Asia/Tokyo");
  });

  it("includes standard curated options in COMMON_TIMEZONES", () => {
    const values = COMMON_TIMEZONES.map((z) => z.value);
    expect(values).toContain("UTC");
    expect(values).toContain("America/New_York");
    expect(values).toContain("Europe/London");
    expect(values).toContain("Asia/Kolkata");
  });
});
