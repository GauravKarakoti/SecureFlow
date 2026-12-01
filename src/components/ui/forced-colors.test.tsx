/**
 * @vitest-environment jsdom
 */
import fs from "node:fs";
import path from "node:path";
import React from "react";
import { render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";
import { Badge } from "./badge";
import { Button } from "./button";
import { Switch } from "./switch";
import { Checkbox } from "./checkbox";
import { Tabs, TabsList, TabsTrigger } from "./tabs";
import { Progress } from "./progress";
import { SeverityBadge } from "./severity-badge";
import { SbomReportCard } from "@/components/findings/sbom-report-card";
import { PolicyCard } from "@/app/dashboard/policies/policy-card";

describe("Forced-colors & High Contrast Mode support (#2168)", () => {
  it("defines @media (forced-colors: active) system color rules in globals.css", () => {
    const cssPath = path.resolve(process.cwd(), "src/app/globals.css");
    const css = fs.readFileSync(cssPath, "utf8");

    expect(css).toContain("@media (forced-colors: active)");
    expect(css).toContain("outline: 2px solid Highlight");
    expect(css).toContain("background-color: Canvas");
    expect(css).toContain("color: CanvasText");
    expect(css).toContain('[aria-current="page"]');
    expect(css).toContain('[role="switch"]');
    expect(css).toContain(".recharts-cartesian-grid line");
    expect(css).toContain(".text-gradient");
  });

  it("applies forced-colors border and focus classes to core UI primitives", () => {
    render(
      <div>
        <Badge data-testid="fc-badge">ACTIVE</Badge>
        <Button data-testid="fc-btn">Action</Button>
        <Switch aria-label="Toggle guard" data-testid="fc-switch" />
        <Checkbox aria-label="Select item" data-testid="fc-checkbox" />
        <Progress value={50} data-testid="fc-progress" />
        <Tabs defaultValue="a">
          <TabsList data-testid="fc-tabs-list">
            <TabsTrigger value="a" data-testid="fc-tab">
              Overview
            </TabsTrigger>
          </TabsList>
        </Tabs>
      </div>,
    );

    const badge = screen.getByTestId("fc-badge");
    expect(badge).toHaveAttribute("data-forced-colors-badge");
    expect(badge.className).toContain("forced-colors:border-[CanvasText]");

    const btn = screen.getByTestId("fc-btn");
    expect(btn.className).toContain("forced-colors:focus-visible:outline");
    expect(btn.className).toContain("forced-colors:border-[ButtonText]");

    const sw = screen.getByTestId("fc-switch");
    expect(sw.className).toContain("forced-colors:border-[ButtonText]");
    expect(sw.className).toContain("forced-colors:data-[state=checked]:bg-[Highlight]");

    const checkbox = screen.getByTestId("fc-checkbox");
    expect(checkbox.className).toContain("forced-colors:border-[ButtonText]");
    expect(checkbox.className).toContain("forced-colors:data-[state=checked]:bg-[Highlight]");

    const progress = screen.getByTestId("fc-progress");
    expect(progress.className).toContain("forced-colors:border-[CanvasText]");

    const tab = screen.getByTestId("fc-tab");
    expect(tab.className).toContain("forced-colors:data-[state=active]:bg-[Highlight]");
    expect(tab.className).toContain("forced-colors:data-[state=active]:text-[HighlightText]");
  });

  it("ensures SeverityBadge conveys severity with icon and text without relying on color", () => {
    const { container } = render(
      <div>
        <SeverityBadge severity="CRITICAL" showCanonical />
        <SeverityBadge severity="HIGH" showCanonical />
        <SeverityBadge severity="MEDIUM" showCanonical />
        <SeverityBadge severity="LOW" showCanonical />
        <SeverityBadge severity="NONE" showCanonical />
      </div>,
    );

    const statuses = screen.getAllByRole("status");
    expect(statuses).toHaveLength(5);
    expect(container.querySelectorAll("svg")).toHaveLength(5);
    expect(screen.getByText(/CRITICAL: Interpol Breach/)).toBeInTheDocument();
    expect(screen.getByText(/NONE: All Clear/)).toBeInTheDocument();
  });

  it("ensures SBOM report status badge includes a non-color status icon", () => {
    render(
      <SbomReportCard
        result={{
          scanId: "scan-1",
          timestamp: new Date("2026-01-01T00:00:00.000Z"),
          status: "VULNERABLE",
          totalDependencies: 1,
          vulnerabilities: [],
        }}
      />,
    );

    const statusBadge = screen.getByRole("status");
    expect(statusBadge).toHaveTextContent("VULNERABLE");
    expect(statusBadge.querySelector("svg")).toBeInTheDocument();
  });

  it("ensures PolicyCard conveys Active/Inactive state with text and icon without relying on opacity or color", () => {
    render(
      <PolicyCard
        id="pol-fc"
        title="Block Exposed Keys"
        description="Blocks exposed API keys"
        isActive={false}
        severity="CRITICAL"
        action="BLOCK"
        rules={["secrets/*"]}
        toggleAction={async () => ({ ok: true })}
      />,
    );

    const statusBadge = screen.getByRole("status");
    expect(statusBadge).toHaveTextContent("Inactive");
    expect(statusBadge.querySelector("svg")).toBeInTheDocument();
  });
});
