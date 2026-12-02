/**
 * @vitest-environment jsdom
 */

import { describe, it, expect } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { SecurityGradeBadge } from "./security-grade-badge";
import { calculateSecurityGrade } from "@/lib/repositories/security-grade";

describe("SecurityGradeBadge (#2144)", () => {
  it("renders letter grade, risk label, and accessible aria-label without relying on color alone", () => {
    const breakdown = calculateSecurityGrade({
      hasScans: true,
      openFindings: [{ severity: "HIGH", createdAt: new Date("2026-11-30T00:00:00Z") }],
      referenceDate: new Date("2026-12-01T00:00:00Z"),
    });

    render(<SecurityGradeBadge grade={breakdown.grade} breakdown={breakdown} />);

    const button = screen.getByRole("button", {
      name: /Security Grade A: Low Risk \(90\/100\)/i,
    });
    expect(button).toBeDefined();
    expect(screen.getByText("A")).toBeDefined();
    expect(screen.getByText("Low Risk")).toBeDefined();
  });

  it("renders N/A and Never Scanned for unscanned repositories", () => {
    const breakdown = calculateSecurityGrade({
      hasScans: false,
      openFindings: [],
    });

    render(<SecurityGradeBadge grade="N/A" breakdown={breakdown} />);

    const button = screen.getByRole("button", {
      name: /Security Grade N\/A: Never Scanned/i,
    });
    expect(button).toBeDefined();
    expect(screen.getByText("N/A")).toBeDefined();
    expect(screen.getByText("Never Scanned")).toBeDefined();
  });

  it("shows breakdown details in tooltip on focus/hover", async () => {
    const breakdown = calculateSecurityGrade({
      hasScans: true,
      openFindings: [{ severity: "CRITICAL", createdAt: new Date("2026-08-01T00:00:00Z") }],
      referenceDate: new Date("2026-12-01T00:00:00Z"),
    });

    render(<SecurityGradeBadge grade={breakdown.grade} breakdown={breakdown} />);

    const button = screen.getByRole("button", { name: /Security Grade F/i });
    fireEvent.focus(button);

    const tooltipMatches = await screen.findAllByText(/By Severity \(weighted\)/i);
    expect(tooltipMatches.length).toBeGreaterThan(0);
    expect((await screen.findAllByText(/By Age Multiplier/i)).length).toBeGreaterThan(0);
  });
});
