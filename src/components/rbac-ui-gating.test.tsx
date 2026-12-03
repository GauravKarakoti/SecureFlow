/**
 * @vitest-environment jsdom
 */
import React from "react";
import { describe, it, expect, vi, beforeAll, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";

vi.mock("@/hooks/use-toast", () => ({
  useToast: () => ({ toast: vi.fn() }),
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ refresh: vi.fn(), push: vi.fn() }),
}));

vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: null }),
}));

import { PolicyCard } from "@/app/dashboard/policies/policy-card";
import { PolicyExportImport } from "@/app/dashboard/policies/policy-export-import";
import { TestPolicyPanel } from "@/app/dashboard/policies/test-policy-panel";
import SuppressionRulesClient from "@/app/admin/suppression-rules/suppression-rules-client";
import OutboundWebhooksCard from "@/components/settings/outbound-webhooks-card";
import ApiTokensCard from "@/components/settings/api-tokens-card";
import MembersClient from "@/app/dashboard/members/members-client";

beforeAll(() => {
  global.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
});

beforeEach(() => {
  vi.clearAllMocks();
});

describe("Dashboard UI Role-Based Control Gating (#2366)", () => {
  it("disables policy switch and Edit button for VIEWER while preserving them for ADMIN/OWNER", () => {
    const { rerender } = render(
      <PolicyCard
        id="tpl-1"
        title="Block Secrets"
        description="Blocks secrets"
        isActive={true}
        severity="CRITICAL"
        action="DENY"
        rules={[]}
        canToggle={false}
        canEdit={false}
        toggleAction={vi.fn(async () => ({ ok: true }))}
      />,
    );

    expect(screen.getByRole("switch")).toBeDisabled();
    expect(screen.getByRole("button", { name: "Edit Block Secrets" })).toBeDisabled();

    rerender(
      <PolicyCard
        id="tpl-1"
        title="Block Secrets"
        description="Blocks secrets"
        isActive={true}
        severity="CRITICAL"
        action="DENY"
        rules={[]}
        canToggle={true}
        canEdit={true}
        toggleAction={vi.fn(async () => ({ ok: true }))}
      />,
    );

    expect(screen.getByRole("switch")).not.toBeDisabled();
    expect(screen.getByRole("button", { name: "Edit Block Secrets" })).not.toBeDisabled();
  });

  it("hides Import button in PolicyExportImport and disables Test Policy run button for VIEWER", () => {
    const { unmount } = render(<PolicyExportImport canImport={false} />);
    expect(screen.getByTestId("export-policies-button")).toBeInTheDocument();
    expect(screen.queryByTestId("import-policies-button")).not.toBeInTheDocument();
    unmount();

    render(
      <TestPolicyPanel
        policies={[{ id: "tpl-1", name: "Secrets", description: "Detect secrets" }]}
        canTest={false}
      />,
    );
    expect(screen.getByRole("button", { name: /Test Policy/i })).toBeDisabled();
  });

  it("hides suppression rule create/edit/delete controls when canManage is false", () => {
    const sampleRule: any = {
      id: "rule-1",
      name: "Test Fixtures",
      description: "Ignore test dir",
      scope: "ALL",
      repositoryIds: [],
      matchCategory: "SECRET",
      matchPolicy: null,
      pathGlob: "tests/**",
      reason: "Test fixtures",
      expiresAt: null,
      createdAt: new Date("2026-01-01"),
      updatedAt: new Date("2026-01-01"),
      thirtyDaySuppressionCount: 2,
    };

    const { rerender } = render(
      <SuppressionRulesClient initialRules={[sampleRule]} repositories={[]} canManage={false} />,
    );

    expect(screen.queryByText(/Create Suppression Rule/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit Test Fixtures" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete Rule" })).not.toBeInTheDocument();

    rerender(
      <SuppressionRulesClient initialRules={[sampleRule]} repositories={[]} canManage={true} />,
    );
    expect(screen.getByText(/Create Suppression Rule/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Edit Test Fixtures" })).toBeInTheDocument();
  });

  it("hides webhook mutation controls and disables switch for non-OWNER (ADMIN/VIEWER)", () => {
    const sampleHook: any = {
      id: "wh-1",
      url: "https://hooks.example.com/sf",
      events: ["scan.completed"],
      description: "SIEM",
      enabled: true,
      createdAt: new Date("2026-01-01"),
      updatedAt: new Date("2026-01-01"),
      latestDelivery: null,
    };

    const { rerender } = render(
      <OutboundWebhooksCard initialWebhooks={[sampleHook]} canManage={false} />,
    );
    expect(screen.queryByRole("button", { name: /Add Webhook/i })).not.toBeInTheDocument();
    expect(screen.getByText(/Owner Only/i)).toBeInTheDocument();
    expect(screen.getByRole("switch")).toBeDisabled();

    rerender(<OutboundWebhooksCard initialWebhooks={[sampleHook]} canManage={true} />);
    expect(screen.getByRole("button", { name: /Add Webhook/i })).toBeInTheDocument();
    expect(screen.getByRole("switch")).not.toBeDisabled();
  });

  it("hides API token creation and revocation buttons when canManage is false", () => {
    const sampleToken: any = {
      id: "tok-1",
      name: "CI Token",
      tokenPrefix: "sf_abc",
      scopes: ["findings:read"],
      expiresAt: null,
      revokedAt: null,
      lastUsedAt: null,
      lastUsedIp: null,
      createdAt: "2026-01-01T00:00:00.000Z",
    };

    const { rerender } = render(<ApiTokensCard initialTokens={[sampleToken]} canManage={false} />);
    expect(screen.queryByRole("button", { name: /Generate New Token/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Revoke/i })).not.toBeInTheDocument();

    rerender(<ApiTokensCard initialTokens={[sampleToken]} canManage={true} />);
    expect(screen.getByRole("button", { name: /Generate New Token/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Revoke/i })).toBeInTheDocument();
  });

  it("hides member role dropdown for non-OWNER and shows OWNER/ADMIN/VIEWER options for OWNER", () => {
    const members: any[] = [
      {
        id: "u-1",
        name: "Alice Owner",
        email: "alice@example.com",
        codename: "TOKYO",
        image: null,
        role: "OWNER",
        roles: ["OWNER"],
        repoCount: 2,
        createdAt: new Date("2026-01-01"),
      },
      {
        id: "u-2",
        name: "Bob Viewer",
        email: "bob@example.com",
        codename: "DENVER",
        image: null,
        role: "VIEWER",
        roles: ["VIEWER"],
        repoCount: 0,
        createdAt: new Date("2026-01-02"),
      },
    ];

    const { rerender } = render(
      <MembersClient members={members} canManage={false} currentUserId="u-2" />,
    );
    expect(screen.queryByTestId("select-role-u-2")).not.toBeInTheDocument();
    expect(screen.getAllByText("Read-only").length).toBeGreaterThan(0);

    rerender(<MembersClient members={members} canManage={true} currentUserId="u-1" />);
    const selfSelect = screen.getByTestId("select-role-u-1") as HTMLSelectElement;
    const targetSelect = screen.getByTestId("select-role-u-2") as HTMLSelectElement;
    expect(selfSelect).toBeDisabled();
    expect(targetSelect).not.toBeDisabled();
    expect(Array.from(targetSelect.options).map((o) => o.value)).toEqual([
      "OWNER",
      "ADMIN",
      "VIEWER",
    ]);
  });
});
