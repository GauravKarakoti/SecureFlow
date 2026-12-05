/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import axe from "axe-core";
import React from "react";
import type { FindingRow } from "@/lib/actions/findings";
import FindingsClient from "./findings-client";

const mockPush = vi.fn();
let currentParams = new URLSearchParams();

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: mockPush,
    replace: mockPush,
    prefetch: vi.fn(),
    refresh: vi.fn(),
  }),
  usePathname: () => "/dashboard/findings",
  useSearchParams: () => currentParams,
}));

vi.mock("react-countup", () => ({
  default: ({ end }: { end: number }) => <span>{end}</span>,
}));

vi.mock("@/components/streaming-explanation", () => ({
  default: () => <div data-testid="streaming-explanation">Explanation</div>,
}));

vi.mock("./finding-triage-controls", () => ({
  default: () => <div data-testid="triage-controls">Triage Controls</div>,
  BulkTriageBar: ({ targets }: { targets: unknown[] }) => (
    <div data-testid="bulk-triage-bar">Bulk bar: {targets.length}</div>
  ),
}));

vi.mock("./bulk-remediation-bar", () => ({
  default: ({ selectedFindings }: { selectedFindings?: unknown[] }) => (
    <div data-testid="bulk-remediation-bar">Remediation: {selectedFindings?.length ?? 0}</div>
  ),
}));

vi.mock("./findings-toolbar", () => ({
  default: ({
    onToggleBulkMode,
    bulkMode,
    canBulkSelect,
  }: {
    onToggleBulkMode?: () => void;
    bulkMode?: boolean;
    canBulkSelect?: boolean;
  }) => (
    <div data-testid="findings-toolbar">
      {canBulkSelect && (
        <button type="button" onClick={onToggleBulkMode}>
          {bulkMode ? "Cancel bulk select" : "Bulk select"}
        </button>
      )}
    </div>
  ),
}));

function seedFindings(count: number): FindingRow[] {
  const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
  const types = ["SECRET", "VULNERABILITY", "MISCONFIG"] as const;
  const baseMs = new Date("2026-11-01T12:00:00Z").getTime();

  return Array.from({ length: count }, (_, index) => ({
    id: `finding-${index}`,
    type: types[index % types.length],
    severity: severities[index % severities.length],
    fileLocation: `src/module-${Math.floor(index / 100)}/file-${index}.ts`,
    lineStart: 10,
    lineEnd: 12,
    codeSnippet: `const key_${index} = "placeholder";`,
    explanation: `Issue explanation ${index}`,
    remediation: `Fix finding ${index}`,
    promptInjectionSuspected: false,
    repositoryId: "repo-1",
    fingerprint: `fp-${index}`,
    triageStatus: "OPEN",
    triageNote: null,
    triageReason: null,
    triageExpiresAt: null,
    issueUrl: null,
    assignee: null,
    createdAt: new Date(baseMs - index * 60_000),
    ageDays: 1,
    isOverdue: false,
    noteCount: 0,
    repositoryFullName: "acme/secureflow",
    pullRequestNumber: 100 + (index % 50),
  }));
}

describe("FindingsClient virtualization (#2137)", () => {
  const seeded10k = seedFindings(10_000);

  const baseProps = {
    findings: seeded10k,
    stats: {
      criticalSecrets: 2500,
      vulnerabilities: 2500,
      misconfigs: 2500,
      other: 2500,
    },
    total: 10_000,
    page: 1,
    pageSize: 10_000,
    totalPages: 1,
    filterOptions: { repositories: [], types: [], severities: [] },
  };

  beforeEach(() => {
    mockPush.mockClear();
    currentParams = new URLSearchParams();
  });

  it("renders only a small DOM window for 10,000 seeded rows while exposing full ARIA row semantics", () => {
    render(<FindingsClient {...baseProps} />);

    const grid = screen.getByRole("grid", { name: "Security findings" });
    expect(grid).toHaveAttribute("aria-rowcount", "10001");

    const stickyHeader = screen.getByTestId("findings-sticky-header");
    expect(stickyHeader).toHaveClass("sticky", "top-0");
    const headerRow = stickyHeader.querySelector('[role="row"]');
    expect(headerRow).toHaveAttribute("aria-rowindex", "1");

    const renderedRows = screen.getAllByTestId("finding-row");
    expect(renderedRows.length).toBeGreaterThan(0);
    expect(renderedRows.length).toBeLessThan(40);
    expect(renderedRows[0]).toHaveAttribute("role", "row");
    expect(renderedRows[0]).toHaveAttribute("aria-rowindex", "2");
  });

  it("keeps scrolling, keyboard navigation, and mid-list virtualization responsive across 10,000 rows", async () => {
    render(<FindingsClient {...baseProps} />);

    const grid = screen.getByTestId("findings-scroll-container");
    const firstTrigger = grid.querySelector<HTMLElement>(
      '[data-index="0"] [data-finding-row-trigger="true"]',
    );
    expect(firstTrigger).not.toBeNull();
    firstTrigger!.focus();

    fireEvent.keyDown(firstTrigger!, { key: "ArrowDown" });
    await waitFor(() => {
      const secondTrigger = grid.querySelector<HTMLElement>(
        '[data-index="1"] [data-finding-row-trigger="true"]',
      );
      expect(secondTrigger).toHaveFocus();
    });

    fireEvent.keyDown(document.activeElement!, { key: "End" });
    await waitFor(() => {
      const lastRow = grid.querySelector<HTMLElement>('[data-index="9999"]');
      expect(lastRow).not.toBeNull();
      expect(lastRow).toHaveAttribute("aria-rowindex", "10001");
      const lastTrigger = lastRow!.querySelector<HTMLElement>('[data-finding-row-trigger="true"]');
      expect(lastTrigger).toHaveFocus();
    });

    // Even after jumping to row 10,000, the mounted DOM row count remains tiny.
    expect(screen.getAllByTestId("finding-row").length).toBeLessThan(40);

    fireEvent.keyDown(document.activeElement!, { key: "Home" });
    await waitFor(() => {
      const topTrigger = grid.querySelector<HTMLElement>(
        '[data-index="0"] [data-finding-row-trigger="true"]',
      );
      expect(topTrigger).toHaveFocus();
    });
  });

  it("selects all 10,000 rows in bulk mode and updates when individual visible rows are toggled", () => {
    render(<FindingsClient {...baseProps} />);

    fireEvent.click(screen.getByText("Bulk select"));
    fireEvent.click(screen.getByLabelText("Select all findings on this page"));

    expect(screen.getByTestId("bulk-triage-bar")).toHaveTextContent("Bulk bar: 10000");

    const firstRowCheckbox = screen.getByLabelText("Select finding in src/module-0/file-0.ts");
    fireEvent.click(firstRowCheckbox);

    expect(screen.getByTestId("bulk-triage-bar")).toHaveTextContent("Bulk bar: 9999");
  });

  it("supports sticky column sorting and preserves filtered counts", () => {
    const filteredSubset = seeded10k.filter((f) => f.severity === "CRITICAL");
    render(
      <FindingsClient {...baseProps} findings={filteredSubset} total={filteredSubset.length} />,
    );

    expect(screen.getByRole("grid", { name: "Security findings" })).toHaveAttribute(
      "aria-rowcount",
      String(filteredSubset.length + 1),
    );

    const stickyHeader = screen.getByTestId("findings-sticky-header");
    const severityHeader = within(stickyHeader).getByRole("columnheader", { name: /Severity/i });
    expect(severityHeader).toBeInTheDocument();
    fireEvent.click(within(stickyHeader).getByRole("button", { name: /Severity/i }));
    expect(mockPush).toHaveBeenCalledWith("/dashboard/findings?sort=severity", { scroll: false });
  });

  it("passes axe accessibility checks on the virtualized findings grid", async () => {
    const { container } = render(<FindingsClient {...baseProps} />);

    const results = await axe.run(container, {
      rules: {
        // jsdom does not implement canvas layout / computed color contrast.
        "color-contrast": { enabled: false },
        region: { enabled: false },
      },
    });

    expect(results.violations).toEqual([]);
  });
});
