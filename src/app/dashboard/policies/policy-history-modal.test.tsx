/**
 * @vitest-environment jsdom
 */
import React from "react";
import { describe, it, expect, vi, beforeAll, beforeEach } from "vitest";
import { render, screen, waitFor, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { PolicyHistoryModal } from "./policy-history-modal";
import type { PolicyVersionDto } from "@/lib/policies/versioning";

const mockToast = vi.hoisted(() => vi.fn());
const mockGetPolicyVersions = vi.hoisted(() => vi.fn());
const mockRollbackPolicy = vi.hoisted(() => vi.fn());

vi.mock("@/hooks/use-toast", () => ({
  useToast: () => ({ toast: mockToast }),
}));

vi.mock("./actions", () => ({
  getPolicyVersions: mockGetPolicyVersions,
  rollbackPolicy: mockRollbackPolicy,
}));

beforeAll(() => {
  global.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
});

describe("PolicyHistoryModal (#2600)", () => {
  const versions: PolicyVersionDto[] = [
    {
      id: "ver-3",
      policyTemplateId: "tpl-custom",
      versionNumber: 3,
      name: "Strict Token Check",
      description: "Require short TTL\nDisallow static secrets\nLog failures",
      severity: "CRITICAL",
      action: "BLOCK",
      rules: [],
      changeType: "EDIT",
      createdAt: "2026-11-15T12:00:00.000Z",
      editor: { id: "u-2", name: "Bob Security", email: "bob@acme.io" },
    },
    {
      id: "ver-2",
      policyTemplateId: "tpl-custom",
      versionNumber: 2,
      name: "Strict Token Check",
      description: "Require short TTL\nAllow temporary dev keys",
      severity: "HIGH",
      action: "REVIEW REQUIRED",
      rules: [],
      changeType: "EDIT",
      createdAt: "2026-11-14T10:00:00.000Z",
      editor: { id: "u-1", name: "Alice Maintainer", email: "alice@acme.io" },
    },
    {
      id: "ver-1",
      policyTemplateId: "tpl-custom",
      versionNumber: 1,
      name: "Strict Token Check",
      description: "Require short TTL",
      severity: "MEDIUM",
      action: "REVIEW REQUIRED",
      rules: [],
      changeType: "CREATE",
      createdAt: "2026-11-13T09:00:00.000Z",
      editor: { id: "u-1", name: "Alice Maintainer", email: "alice@acme.io" },
    },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    mockGetPolicyVersions.mockResolvedValue(versions);
    mockRollbackPolicy.mockResolvedValue({ ok: true, versionNumber: 4 });
  });

  it("loads version history automatically when opened and shows authors and diff between two versions", async () => {
    render(
      <PolicyHistoryModal
        policyId="tpl-custom"
        policyName="Strict Token Check"
        currentDescription="Require short TTL\nDisallow static secrets\nLog failures"
        currentSeverity="CRITICAL"
        currentAction="BLOCK"
        isOpen={true}
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(mockGetPolicyVersions).toHaveBeenCalledWith("tpl-custom");
      expect(screen.getByTestId("version-item-3")).toBeInTheDocument();
    });

    // Shows authors
    expect(screen.getAllByText(/Bob Security/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Alice Maintainer/).length).toBeGreaterThan(0);

    // Defaults to comparing v2 against v3
    const diffOutput = screen.getByTestId("policy-diff-output");
    expect(diffOutput.textContent).toContain("Differences (v2 → Version 3)");
    expect(diffOutput.textContent).toContain("-Allow temporary dev keys");
    expect(diffOutput.textContent).toContain("+Disallow static secrets");
    expect(diffOutput.textContent).toContain("+Log failures");

    // Shows metadata diff (Severity and Action)
    const metaDiff = screen.getByTestId("policy-metadata-diff");
    expect(metaDiff.textContent).toContain("Severity: HIGH → CRITICAL");
    expect(metaDiff.textContent).toContain("Action: REVIEW REQUIRED → BLOCK");

    // User can pick Version 1 vs Version 2 explicitly via selectors
    fireEvent.change(screen.getByTestId("compare-base-select"), { target: { value: "ver-1" } });
    fireEvent.change(screen.getByTestId("compare-target-select"), { target: { value: "ver-2" } });

    await waitFor(() => {
      expect(screen.getByTestId("policy-diff-output").textContent).toContain(
        "Differences (v1 → Version 2)",
      );
    });
    expect(screen.getByTestId("policy-diff-output").textContent).toContain(
      "+Allow temporary dev keys",
    );
  });

  it("restores the selected historical version into a new version entry", async () => {
    const onClose = vi.fn();
    render(
      <PolicyHistoryModal
        policyId="tpl-custom"
        policyName="Strict Token Check"
        currentDescription="Require short TTL\nDisallow static secrets\nLog failures"
        currentSeverity="CRITICAL"
        isOpen={true}
        onClose={onClose}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("version-item-1")).toBeInTheDocument();
    });

    await userEvent.click(screen.getByTestId("version-item-1"));
    await userEvent.click(screen.getByTestId("restore-version-button"));

    await waitFor(() => {
      expect(mockRollbackPolicy).toHaveBeenCalledWith({
        templateId: "tpl-custom",
        versionId: "ver-1",
      });
    });

    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Policy restored",
        description: "Restored to version 1. Created version 4.",
      }),
    );
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("renders empty state when policy has no recorded versions", async () => {
    mockGetPolicyVersions.mockResolvedValueOnce([]);

    render(
      <PolicyHistoryModal
        policyId="tpl-empty"
        policyName="Empty Policy"
        currentDescription="Initial text"
        currentSeverity="LOW"
        isOpen={true}
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText(/No previous versions recorded/i)).toBeInTheDocument();
    });
  });
});
