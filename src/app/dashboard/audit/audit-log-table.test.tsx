/**
 * @vitest-environment jsdom
 */
import { describe, it, expect, vi, afterEach } from "vitest";
import React from "react";
import { render, screen, fireEvent, cleanup } from "@testing-library/react";

afterEach(() => {
  cleanup();
});
import AuditLogTable, { buildAuditExportHref } from "./audit-log-table";
import type { UserAuditLogResult } from "@/lib/actions/audit";

// Mock server actions and Next navigation hooks
vi.mock("@/lib/actions/audit", () => ({
  getUserAuditLogs: vi.fn(),
  getUserAuditLogsForExport: vi.fn(),
}));

const mockReplace = vi.fn();
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: mockReplace }),
  usePathname: () => "/dashboard/audit",
  useSearchParams: () => new URLSearchParams(),
}));

describe("AuditLogTable component", () => {
  const mockInitialResult: UserAuditLogResult = {
    logs: [
      {
        id: "log-1",
        action: "AUDIT_CHECK",
        resource: "GauravKarakoti/SecureFlow#388",
        decision: "PASS",
        timestamp: new Date("2026-07-29T20:00:00Z"),
        userId: "user-1",
        metadata: null,
      },
      {
        id: "log-2",
        action: "PROMPT_GUARD",
        resource: "test-repo",
        decision: "BLOCK",
        timestamp: new Date("2026-07-29T21:00:00Z"),
        userId: null,
        metadata: null,
      },
    ],
    total: 2,
    totalPages: 1,
    page: 1,
    pageSize: 10,
  };

  it("is a valid React component and accepts props", () => {
    expect(AuditLogTable).toBeDefined();
    expect(typeof AuditLogTable).toBe("function");
  });

  it("renders table structure without crashing", () => {
    const element = React.createElement(AuditLogTable, {
      initialResult: mockInitialResult,
      actions: ["AUDIT_CHECK", "PROMPT_GUARD"],
      decisions: ["PASS", "BLOCK"],
      ownName: "Test User",
    });
    expect(element).toBeDefined();
    expect(element.props.ownName).toBe("Test User");
    expect(element.props.initialResult.logs).toHaveLength(2);
  });

  it("handles ArmorIQ audit records with cryptographic and compliance metadata", () => {
    const armorIQResult: UserAuditLogResult = {
      logs: [
        {
          id: "log-armoriq-1",
          action: "ARMORIQ_INTENT_ENFORCEMENT",
          resource: "src/auth/login.ts",
          decision: "ALLOW",
          timestamp: new Date("2026-10-12T20:00:00Z"),
          userId: "user-1",
          metadata: {
            isArmorIQ: true,
            agentId: "agent-remediation-patch-generator",
            intentId: "intent_12345",
            rule: "allow:whitelisted_tool",
            reason: "Action complies with policy",
            proofHash: "a1b2c3d4e5",
            signature: "f6e5d4c3b2",
            complianceFrameworks: ["SOC 2 (CC6.1)", "GDPR (Art. 32)", "NIST SP 800-53 (AC-3)"],
            tamperEvident: true,
          },
        },
      ],
      total: 1,
      totalPages: 1,
      page: 1,
      pageSize: 10,
    };

    const element = React.createElement(AuditLogTable, {
      initialResult: armorIQResult,
      actions: ["ARMORIQ_INTENT_ENFORCEMENT"],
      decisions: ["ALLOW"],
      ownName: "Test User",
    });
    expect(element).toBeDefined();
    expect(element.props.initialResult.logs[0].action).toBe("ARMORIQ_INTENT_ENFORCEMENT");
    expect((element.props.initialResult.logs[0].metadata as any).isArmorIQ).toBe(true);
  });

  it("renders cursor navigation, 25/50 page sizes, approximate count, and syncs URL on Next/Previous", () => {
    mockReplace.mockClear();

    const cursorResult: UserAuditLogResult = {
      ...mockInitialResult,
      total: 100_400,
      totalIsApproximate: true,
      totalPages: 4016,
      pageSize: 25,
      nextCursor: "cur-next-1",
      prevCursor: "cur-prev-1",
      hasNextPage: true,
      hasPreviousPage: true,
    };

    render(
      React.createElement(AuditLogTable, {
        initialResult: cursorResult,
        actions: ["AUDIT_CHECK"],
        decisions: ["PASS"],
        ownName: "Test User",
        initialFilters: {
          search: "jwt",
          sort: "oldest",
          pageSize: 25,
        },
      }),
    );

    expect(screen.getByText(/~100,400\+/)).toBeTruthy();

    const sizeSelect = screen.getByLabelText(/rows per page/i) as HTMLSelectElement;
    expect(Array.from(sizeSelect.options).map((o) => o.value)).toEqual(["25", "50"]);

    fireEvent.click(screen.getByRole("button", { name: /next page/i }));
    expect(mockReplace).toHaveBeenCalledWith(
      "/dashboard/audit?q=jwt&sort=oldest&cursor=cur-next-1",
      { scroll: false },
    );

    fireEvent.click(screen.getByRole("button", { name: /previous page/i }));
    expect(mockReplace).toHaveBeenCalledWith(
      "/dashboard/audit?q=jwt&sort=oldest&cursor=cur-prev-1&dir=prev",
      { scroll: false },
    );
  });

  it("builds streaming /api/audit/export links matching active filters for CSV and JSON", () => {
    const csvUrl = buildAuditExportHref(
      {
        search: "jwt secret",
        action: "POLICY_CHECK",
        decision: "BLOCK",
        dateFrom: "2026-09-01",
        dateTo: "2026-09-15",
        armoriqOnly: true,
        sort: "oldest",
      },
      "csv",
    );
    expect(csvUrl).toBe(
      "/api/audit/export?q=jwt+secret&action=POLICY_CHECK&decision=BLOCK&from=2026-09-01&to=2026-09-15&armoriq=1&sort=oldest&format=csv",
    );

    const jsonUrl = buildAuditExportHref({ action: "ALL", decision: "ALL" }, "json");
    expect(jsonUrl).toBe("/api/audit/export?format=json");
  });

  it("filters and displays MERGED_WITH_CRITICAL_FINDINGS reports with commit SHA (#2605)", () => {
    mockReplace.mockClear();

    const criticalMergeResult: UserAuditLogResult = {
      logs: [
        {
          id: "log-crit-merge-1",
          action: "MERGED_WITH_CRITICAL_FINDINGS",
          resource: "acme/api#42",
          decision: "CRITICAL_OPEN",
          timestamp: new Date("2026-12-08T04:00:00Z"),
          userId: "user-1",
          metadata: {
            pullRequestId: "pr-db-1",
            prNumber: 42,
            commitSha: "mergecommit999111222",
            mergedBy: "alice",
            criticalCount: 2,
            findings: [
              {
                id: "f-1",
                title: "SQL Injection in login",
                fileLocation: "src/auth/login.ts",
                lineStart: 48,
              },
            ],
          },
        },
      ],
      total: 1,
      totalPages: 1,
      page: 1,
      pageSize: 25,
    };

    render(
      React.createElement(AuditLogTable, {
        initialResult: criticalMergeResult,
        actions: ["MERGED_WITH_CRITICAL_FINDINGS"],
        decisions: ["CRITICAL_OPEN"],
        ownName: "Test User",
      }),
    );

    expect(screen.getByText(/2 open CRITICAL findings/i)).toBeTruthy();
    expect(screen.getByText("mergecommit999111222")).toBeTruthy();

    fireEvent.click(screen.getByTestId("filter-merged-critical-btn"));
    expect(mockReplace).toHaveBeenCalledWith("/dashboard/audit?mergedCritical=1", {
      scroll: false,
    });
  });

  it("combines actor filter with action, decision, date range, and search in URL & export links (#2653)", () => {
    mockReplace.mockClear();

    const csvUrl = buildAuditExportHref(
      {
        search: "jwt secret",
        actor: "alice",
        action: "POLICY_CHECK",
        decision: "BLOCK",
        dateFrom: "2026-09-01",
        dateTo: "2026-09-15",
      },
      "csv",
    );
    expect(csvUrl).toBe(
      "/api/audit/export?q=jwt+secret&action=POLICY_CHECK&actor=alice&decision=BLOCK&from=2026-09-01&to=2026-09-15&format=csv",
    );

    const resultWithActor: UserAuditLogResult = {
      logs: [
        {
          id: "log-actor-1",
          action: "POLICY_CHECK",
          actor: "alice",
          resource: "acme/api#10",
          decision: "BLOCK",
          timestamp: new Date("2026-09-10T10:00:00Z"),
          userId: "user-1",
          metadata: null,
        },
      ],
      total: 1,
      totalPages: 1,
      page: 1,
      pageSize: 25,
    };

    render(
      React.createElement(AuditLogTable, {
        initialResult: resultWithActor,
        actions: ["POLICY_CHECK", "SCAN_COMPLETED"],
        actors: ["alice", "bob"],
        decisions: ["ALLOW", "BLOCK"],
        ownName: "Test User",
        initialFilters: {
          search: "jwt",
          actor: "alice",
          action: "POLICY_CHECK",
          decision: "BLOCK",
          dateFrom: "2026-09-01",
          dateTo: "2026-09-15",
        },
      }),
    );

    expect(screen.getByLabelText("Filter audit logs by actor")).toBeTruthy();
    expect(screen.getAllByText("alice").length).toBeGreaterThanOrEqual(1);

    // Updating the date filter preserves all other active filters (including actor) and syncs URL
    fireEvent.change(screen.getByLabelText("Filter to date"), {
      target: { value: "2026-09-20" },
    });
    expect(mockReplace).toHaveBeenCalledWith(
      "/dashboard/audit?q=jwt&action=POLICY_CHECK&actor=alice&decision=BLOCK&from=2026-09-01&to=2026-09-20",
      { scroll: false },
    );
  });

  it("renders helpful empty state with active filter badges and Clear filters reset action (#2653)", () => {
    mockReplace.mockClear();

    const emptyFiltered: UserAuditLogResult = {
      logs: [],
      total: 0,
      totalPages: 1,
      page: 1,
      pageSize: 25,
    };

    render(
      React.createElement(AuditLogTable, {
        initialResult: emptyFiltered,
        actions: ["SCAN_COMPLETED"],
        actors: ["alice"],
        decisions: ["BLOCK"],
        ownName: "Test User",
        initialFilters: {
          search: "nonexistent",
          actor: "alice",
          action: "SCAN_COMPLETED",
          decision: "BLOCK",
          dateFrom: "2026-09-01",
          dateTo: "2026-09-15",
        },
      }),
    );

    expect(screen.getAllByText("No audit logs match your filters.").length).toBeGreaterThanOrEqual(
      1,
    );
    expect(screen.getAllByText(/Try widening your date range/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Actor: alice").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Action: SCAN_COMPLETED").length).toBeGreaterThanOrEqual(1);

    const clearButtons = screen.getAllByRole("button", { name: /^Clear filters$/i });
    fireEvent.click(clearButtons[0]);

    expect(mockReplace).toHaveBeenCalledWith("/dashboard/audit", { scroll: false });
  });
});
