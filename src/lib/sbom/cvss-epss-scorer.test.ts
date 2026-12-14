import { describe, expect, it } from "vitest";
import type { VulnerabilityMatch } from "@/types/sbom";
import {
  computeExploitabilityScore,
  parseCvssV31Vector,
  prioritizeVulnerabilityMatches,
} from "./cvss-epss-scorer";

describe("cvss-epss-scorer (#2694)", () => {
  it("parses CVSS v3.1 vectors accurately including Scope Changed", () => {
    // Log4Shell-like CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H -> 10.0 CRITICAL
    const critical = parseCvssV31Vector(
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    );
    expect(critical).not.toBeNull();
    expect(critical?.baseScore).toBe(10);
    expect(critical?.severity).toBe("CRITICAL");

    // Medium local vector
    const med = parseCvssV31Vector(
      "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:H/I:N/A:N",
    );
    expect(med).not.toBeNull();
    expect(med?.baseScore).toBeGreaterThanOrEqual(4.0);
    expect(med?.baseScore).toBeLessThan(7.0);
    expect(med?.severity).toBe("MEDIUM");

    expect(parseCvssV31Vector("INVALID")).toBeNull();
  });

  it("computes composite exploitability score and SLA tier deterministically", () => {
    const kev = computeExploitabilityScore({
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      epssScore: 0.92,
      kevListed: true,
    });
    expect(kev.slaTier).toBe("P0_IMMEDIATE");
    expect(kev.compositeScore).toBeGreaterThan(90);

    const low = computeExploitabilityScore({
      cvssScore: 2.0,
      epssScore: 0.01,
      kevListed: false,
    });
    expect(low.slaTier).toBe("P3_90D");
    expect(low.compositeScore).toBeLessThan(35);
  });

  it("prioritizes VulnerabilityMatch arrays by composite exploitability score", () => {
    const matches: VulnerabilityMatch[] = [
      {
        id: "CVE-2024-0001",
        packageName: "pkg-a",
        packageVersion: "1.0.0",
        severity: "HIGH",
        summary: "High without EPSS",
      },
      {
        id: "CVE-2024-0002",
        packageName: "pkg-b",
        packageVersion: "2.0.0",
        severity: "HIGH",
        summary: "High with KEV + EPSS",
      },
    ];

    const ranked = prioritizeVulnerabilityMatches(matches, {
      "CVE-2024-0001": { cvssScore: 7.5, epssScore: 0.02, kevListed: false },
      "CVE-2024-0002": { cvssScore: 7.5, epssScore: 0.88, kevListed: true },
    });

    expect(ranked.map((r) => r.id)).toEqual(["CVE-2024-0002", "CVE-2024-0001"]);
    expect(ranked[0].exploitability.slaTier).toBe("P0_IMMEDIATE");
  });
});
