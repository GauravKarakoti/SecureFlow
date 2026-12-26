/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import RemediationCalendarDialog from "./remediation-calendar-dialog";

describe("RemediationCalendarDialog (#3077)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("updates ICS download href by repository & owner and supports generating, regenerating, and revoking feed URL", async () => {
    const generatedToken = "sfcal_" + "b".repeat(64);
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ hasToken: false, tokenPrefix: null, createdAt: null }),
      } as unknown as Response)
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          ok: true,
          token: generatedToken,
          tokenPrefix: generatedToken.slice(0, 14),
          createdAt: "2026-12-24T00:00:00.000Z",
        }),
      } as unknown as Response)
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ ok: true, hasToken: false }),
      } as unknown as Response);

    render(
      <RemediationCalendarDialog
        repositories={[
          { id: "repo-1", fullName: "acme/api" },
          { id: "repo-2", fullName: "acme/web" },
        ]}
      />,
    );

    fireEvent.click(screen.getByTestId("calendar-feed-button"));
    await screen.findByTestId("remediation-calendar-dialog");

    // Filter by repository and owner
    fireEvent.change(screen.getByLabelText("Repository Filter"), {
      target: { value: "repo-2" },
    });
    fireEvent.change(screen.getByLabelText("Owner Filter"), {
      target: { value: "assigned_to_me" },
    });

    const downloadLink = screen.getByTestId("download-ics-link") as HTMLAnchorElement;
    expect(downloadLink.getAttribute("href")).toContain("repositoryId=repo-2");
    expect(downloadLink.getAttribute("href")).toContain("owner=assigned_to_me");
    expect(downloadLink.getAttribute("href")).toContain("download=1");

    // Generate subscribable feed URL
    fireEvent.click(screen.getByTestId("regenerate-calendar-token-button"));
    const feedInput = (await screen.findByTestId("calendar-feed-url-input")) as HTMLInputElement;
    expect(feedInput.value).toContain(`token=${generatedToken}`);
    expect(feedInput.value).toContain("repositoryId=repo-2");
    expect(feedInput.value).toContain("owner=assigned_to_me");

    // Revoke feed URL
    fireEvent.click(screen.getByTestId("revoke-calendar-token-button"));
    await waitFor(() => {
      expect(screen.queryByTestId("calendar-feed-url-input")).not.toBeInTheDocument();
    });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});
