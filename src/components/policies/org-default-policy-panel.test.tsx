/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { OrgDefaultPolicyPanel } from "./org-default-policy-panel";

describe("OrgDefaultPolicyPanel Component (#3277)", () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("toggles locks, updates organization defaults, and saves via PUT /api/policies/organization", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        ok: true,
        policySet: {
          id: "org-1",
          organizationSlug: "default",
          name: "Organization Default Policy Set",
          gateBlockOn: "HIGH",
          gateReviewOn: null,
          minCommentConfidence: null,
          minBlockingConfidence: null,
          filterBlocking: null,
          includeDefaults: null,
          skipDrafts: null,
          requestChangesOnCritical: null,
          commitEmailCheckEnabled: null,
          enabledPresets: [],
          lockedSettings: ["gateBlockOn"],
          lockedPolicyIds: [],
          ruleDefaults: [],
          templates: [],
          updatedAt: null,
        },
      }),
    });
    globalThis.fetch = fetchMock as typeof globalThis.fetch;

    render(
      <OrgDefaultPolicyPanel
        canEdit={true}
        initialPolicySet={{
          id: null,
          organizationSlug: "default",
          name: "Organization Default Policy Set",
          gateBlockOn: null,
          gateReviewOn: null,
          minCommentConfidence: null,
          minBlockingConfidence: null,
          filterBlocking: null,
          includeDefaults: null,
          skipDrafts: null,
          requestChangesOnCritical: null,
          commitEmailCheckEnabled: null,
          enabledPresets: [],
          lockedSettings: [],
          lockedPolicyIds: [],
          ruleDefaults: [],
          templates: [],
          updatedAt: null,
        }}
      />,
    );

    fireEvent.click(screen.getByTestId("org-setting-gateBlockOn-HIGH"));
    fireEvent.click(screen.getByTestId("org-lock-toggle-gateBlockOn"));
    expect(screen.getByTestId("org-lock-badge-gateBlockOn")).toHaveTextContent("Locked");

    fireEvent.click(screen.getByTestId("save-org-policy-set-button"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/policies/organization",
        expect.objectContaining({
          method: "PUT",
        }),
      );
    });
  });
});
