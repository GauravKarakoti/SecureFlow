/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { EffectivePolicyPanel } from "./effective-policy-panel";
import { resolveEffectiveRepositoryPolicy } from "@/lib/policies/org-inheritance";

describe("EffectivePolicyPanel Component (#3277)", () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  const basePolicy = resolveEffectiveRepositoryPolicy({
    organizationPolicySet: {
      id: "org-1",
      organizationSlug: "acme",
      name: "Acme Security Baseline",
      gateBlockOn: "HIGH",
      requestChangesOnCritical: true,
      lockedSettings: ["gateBlockOn"],
      ruleDefaults: [
        {
          policyTemplateId: "tpl-1",
          isActive: true,
          severityOverride: "CRITICAL",
          enforcementMode: "ENFORCE",
          isLocked: true,
        },
      ],
    },
    repositoryOverride: {
      repositoryId: "repo-1",
      skipDrafts: true,
    },
    policyTemplates: [
      {
        id: "tpl-1",
        name: "Block Exposed Secrets",
        severity: "CRITICAL",
        enforcementMode: "ENFORCE",
        isDefault: true,
      },
    ],
  });

  it("displays setting origins (organization, repository, default) and lock indicators", () => {
    render(<EffectivePolicyPanel repositoryId="repo-1" initialPolicy={basePolicy} />);

    expect(screen.getByTestId("origin-badge-gateBlockOn")).toHaveTextContent("organization");
    expect(screen.getByTestId("lock-badge-gateBlockOn")).toHaveTextContent("locked");
    expect(screen.getByTestId("locked-notice-gateBlockOn")).toHaveTextContent(
      "Locked by organization",
    );

    expect(screen.getByTestId("origin-badge-skipDrafts")).toHaveTextContent("repository");
    expect(screen.getByTestId("lock-badge-skipDrafts")).toHaveTextContent("unlocked");

    expect(screen.getByTestId("origin-badge-includeDefaults")).toHaveTextContent("default");
    expect(screen.getByTestId("rule-origin-tpl-1")).toHaveTextContent("organization");
    expect(screen.getByTestId("effective-rule-switch-tpl-1")).toBeDisabled();
  });

  it("submits unlocked setting overrides via PUT /api/repositories/[id]/effective-policy", async () => {
    const updatedPolicy = resolveEffectiveRepositoryPolicy({
      organizationPolicySet: {
        id: "org-1",
        organizationSlug: "acme",
        gateBlockOn: "HIGH",
        lockedSettings: ["gateBlockOn"],
      },
      repositoryOverride: {
        repositoryId: "repo-1",
        skipDrafts: false,
      },
    });

    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ ok: true, effectivePolicy: updatedPolicy }),
    });
    globalThis.fetch = fetchMock as typeof globalThis.fetch;

    render(<EffectivePolicyPanel repositoryId="repo-1" initialPolicy={basePolicy} />);

    fireEvent.click(screen.getByTestId("override-switch-skipDrafts"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/repositories/repo-1/effective-policy",
        expect.objectContaining({
          method: "PUT",
        }),
      );
    });
  });

  it("renders blocked override report when locked override attempts exist", () => {
    const blockedPolicy = resolveEffectiveRepositoryPolicy({
      organizationPolicySet: {
        id: "org-1",
        organizationSlug: "acme",
        gateBlockOn: "CRITICAL",
        lockedSettings: ["gateBlockOn"],
      },
      repositoryOverride: {
        repositoryId: "repo-1",
        gateBlockOn: "LOW",
      },
    });

    render(<EffectivePolicyPanel repositoryId="repo-1" initialPolicy={blockedPolicy} />);

    expect(screen.getByTestId("blocked-override-report")).toHaveTextContent(
      "PR Block Severity Threshold",
    );
  });
});
