/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import React from "react";

const { toastSuccessMock, toastErrorMock } = vi.hoisted(() => ({
  toastSuccessMock: vi.fn(),
  toastErrorMock: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: {
    success: toastSuccessMock,
    error: toastErrorMock,
  },
}));

vi.mock("next/link", () => ({
  default: ({ href, children }: { href: string; children: React.ReactNode }) => (
    <a href={href}>{children}</a>
  ),
}));

import PrivacyCard from "./privacy-card";

describe("PrivacyCard component (#2551)", () => {
  const originalFetch = globalThis.fetch;
  const originalCreateObjectURL = URL.createObjectURL;
  const originalRevokeObjectURL = URL.revokeObjectURL;

  beforeEach(() => {
    vi.clearAllMocks();
    URL.createObjectURL = vi.fn(() => "blob:mock-export");
    URL.revokeObjectURL = vi.fn();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    URL.createObjectURL = originalCreateObjectURL;
    URL.revokeObjectURL = originalRevokeObjectURL;
  });

  it("downloads JSON user data archive when clicking Download my data", async () => {
    const archive = { schemaVersion: "1.0", repositories: [], findings: [] };
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: true,
      headers: new Headers({
        "Content-Disposition": 'attachment; filename="secureflow-privacy-export-2026-12-07.json"',
      }),
      text: async () => JSON.stringify(archive),
    } as unknown as Response);

    const anchorClickSpy = vi
      .spyOn(window.HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});

    render(<PrivacyCard accountName="alice-dev" />);

    fireEvent.click(screen.getByTestId("download-my-data-button"));

    await waitFor(() => {
      expect(globalThis.fetch).toHaveBeenCalledWith("/api/privacy/export", {
        method: "GET",
        headers: { Accept: "application/json" },
      });
      expect(anchorClickSpy).toHaveBeenCalledTimes(1);
      expect(toastSuccessMock).toHaveBeenCalledWith(
        "Downloaded your personal SecureFlow data archive.",
      );
    });

    anchorClickSpy.mockRestore();
  });

  it("requires typing exact confirmation before calling DELETE /api/privacy/account", async () => {
    const onAccountDeleted = vi.fn();
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ deleted: true }),
    } as unknown as Response);

    render(<PrivacyCard accountName="alice-dev" onAccountDeleted={onAccountDeleted} />);

    const deleteButton = screen.getByTestId("delete-account-button") as HTMLButtonElement;
    const confirmInput = screen.getByTestId("delete-account-confirm-input");

    expect(deleteButton.disabled).toBe(true);

    // Partial / wrong confirmation keeps button disabled
    fireEvent.change(confirmInput, { target: { value: "alice" } });
    expect(deleteButton.disabled).toBe(true);

    // Exact match enables deletion
    fireEvent.change(confirmInput, { target: { value: "alice-dev" } });
    expect(deleteButton.disabled).toBe(false);

    fireEvent.click(deleteButton);

    await waitFor(() => {
      expect(globalThis.fetch).toHaveBeenCalledWith("/api/privacy/account", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirmation: "alice-dev" }),
      });
      expect(onAccountDeleted).toHaveBeenCalledTimes(1);
    });
  });

  it("displays an error alert if account deletion request fails", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: false,
      json: async () => ({ error: "Confirmation mismatch." }),
    } as unknown as Response);

    render(<PrivacyCard accountName="alice-dev" />);

    fireEvent.change(screen.getByTestId("delete-account-confirm-input"), {
      target: { value: "alice-dev" },
    });
    fireEvent.click(screen.getByTestId("delete-account-button"));

    await waitFor(() => {
      expect(screen.getByTestId("delete-account-error").textContent).toBe("Confirmation mismatch.");
      expect(toastErrorMock).toHaveBeenCalledWith("Confirmation mismatch.");
    });
  });
});
