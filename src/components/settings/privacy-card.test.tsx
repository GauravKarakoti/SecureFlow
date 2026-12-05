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
  default: ({
    href,
    children,
    className,
  }: {
    href: string;
    children: React.ReactNode;
    className?: string;
  }) => (
    <a href={href} className={className}>
      {children}
    </a>
  ),
}));

import PrivacyCard from "./privacy-card";

describe("PrivacyCard component (#2409)", () => {
  const originalFetch = global.fetch;
  const originalCreateObjectURL = URL.createObjectURL;
  const originalRevokeObjectURL = URL.revokeObjectURL;

  beforeEach(() => {
    vi.clearAllMocks();
    URL.createObjectURL = vi.fn(() => "blob:mock-url");
    URL.revokeObjectURL = vi.fn();
  });

  afterEach(() => {
    global.fetch = originalFetch;
    URL.createObjectURL = originalCreateObjectURL;
    URL.revokeObjectURL = originalRevokeObjectURL;
  });

  it("downloads personal JSON archive when Download my data is clicked", async () => {
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({
        "Content-Disposition": 'attachment; filename="secureflow-privacy-export-2026-12-04.json"',
      }),
      text: vi.fn().mockResolvedValue('{"userId":"user-a"}'),
    });

    render(<PrivacyCard accountName="alice-dev" />);

    fireEvent.click(screen.getByTestId("download-my-data-button"));

    await waitFor(() => {
      expect(global.fetch).toHaveBeenCalledWith(
        "/api/privacy/export",
        expect.objectContaining({ method: "GET" }),
      );
      expect(toastSuccessMock).toHaveBeenCalled();
    });
  });

  it("requires exact typed account name confirmation before enabling and executing deletion", async () => {
    const onDeleted = vi.fn();
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue({ deleted: true }),
    });

    render(<PrivacyCard accountName="alice-dev" onAccountDeleted={onDeleted} />);

    const deleteBtn = screen.getByTestId("delete-account-button") as HTMLButtonElement;
    const input = screen.getByTestId("delete-account-confirm-input");

    expect(deleteBtn.disabled).toBe(true);

    fireEvent.change(input, { target: { value: "wrong-name" } });
    expect(deleteBtn.disabled).toBe(true);

    fireEvent.change(input, { target: { value: "alice-dev" } });
    expect(deleteBtn.disabled).toBe(false);

    fireEvent.click(deleteBtn);

    await waitFor(() => {
      expect(global.fetch).toHaveBeenCalledWith(
        "/api/privacy/account",
        expect.objectContaining({
          method: "DELETE",
          body: JSON.stringify({ confirmation: "alice-dev" }),
        }),
      );
      expect(onDeleted).toHaveBeenCalledTimes(1);
    });
  });
});
