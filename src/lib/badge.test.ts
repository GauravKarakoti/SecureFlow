import { describe, it, expect } from "vitest";
import { generateBadgeSvg, type BadgeState } from "./badge";

describe("generateBadgeSvg", () => {
  const states: BadgeState[] = ["passing", "review required", "blocked", "unknown", "error"];

  it.each(states)("generates valid SVG for state '%s'", (state) => {
    const svg = generateBadgeSvg(state);
    expect(svg).toMatch(/^<svg /);
    expect(svg).toContain("</svg>");
    expect(svg).toContain("SecureFlow");
    expect(svg).toContain(state);
    expect(svg).toContain('role="img"');
    expect(svg).toContain(`aria-label="SecureFlow: ${state}"`);
    expect(svg).toContain(`<title>SecureFlow: ${state}</title>`);
  });

  it("uses green for passing", () => {
    expect(generateBadgeSvg("passing")).toContain("#4c1");
  });

  it("uses yellow for review required", () => {
    expect(generateBadgeSvg("review required")).toContain("#dfb317");
  });

  it("uses red for blocked", () => {
    expect(generateBadgeSvg("blocked")).toContain("#e05d44");
  });

  it("uses grey for unknown", () => {
    expect(generateBadgeSvg("unknown")).toContain("#9f9f9f");
  });

  it("uses red for error", () => {
    expect(generateBadgeSvg("error")).toContain("#e05d44");
  });

  it("correctly centers message text inside the right rectangle", () => {
    const svg = generateBadgeSvg("passing");
    // Message center should be (labelWidth + messageWidth / 2) * 10
    // Label "SecureFlow" length 10 -> width 78. Message "passing" length 7 -> width 58.
    // labelWidth = 78, messageWidth = 58 -> messageCenter = (78 + 29) * 10 = 1070
    expect(svg).toContain('x="1070"');
    expect(svg).toContain('x="390"'); // labelCenter = 78 / 2 * 10 = 390
  });

  describe("BadgeOptions support", () => {
    it("generates passing badge with 0 findings", () => {
      const svg = generateBadgeSvg({ status: "passing" });
      expect(svg).toContain("passing");
      expect(svg).toContain("#4c1");
      expect(svg).toMatch(/^<svg xmlns="http:\/\/www.w3.org\/2000\/svg"/);
    });

    it("generates findings count badge in findings style", () => {
      const svg = generateBadgeSvg({
        status: "findings",
        findingsCount: 3,
        severity: "HIGH",
        style: "findings",
      });
      expect(svg).toContain("3 findings");
      expect(svg).toContain("#e05d44");
      expect(svg).toContain('aria-label="SecureFlow: 3 findings"');
    });

    it("handles singular 1 finding correctly", () => {
      const svg = generateBadgeSvg({
        status: "findings",
        findingsCount: 1,
        severity: "MEDIUM",
        style: "findings",
      });
      expect(svg).toContain("1 finding");
      expect(svg).toContain("#dfb317");
    });

    it("generates severity badge in severity style", () => {
      const svgCritical = generateBadgeSvg({
        status: "findings",
        findingsCount: 2,
        severity: "CRITICAL",
        style: "severity",
      });
      expect(svgCritical).toContain("critical");
      expect(svgCritical).toContain("#cb2431");

      const svgLow = generateBadgeSvg({
        status: "findings",
        findingsCount: 1,
        severity: "LOW",
        style: "severity",
      });
      expect(svgLow).toContain("low");
      expect(svgLow).toContain("#3b82f6");
    });

    it("generates error badge in error state", () => {
      const svg = generateBadgeSvg({ status: "error" });
      expect(svg).toContain("error");
      expect(svg).toContain("#e05d44");
      expect(svg).toContain('aria-label="SecureFlow: error"');
    });

    it("supports custom label and message", () => {
      const svg = generateBadgeSvg({
        label: "Security Gate",
        message: "verified",
        color: "#10b981",
      });
      expect(svg).toContain("Security Gate");
      expect(svg).toContain("verified");
      expect(svg).toContain("#10b981");
    });
  });
});
