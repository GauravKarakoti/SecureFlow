/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { RotationConfirmation } from "./rotation-confirmation";

const { mockToast, mockConfirm, mockRefresh } = vi.hoisted(() => ({
  mockToast: vi.fn(),
  mockConfirm: vi.fn(),
  mockRefresh: vi.fn(),
}));

vi.mock("@/hooks/use-toast", () => ({
  useToast: () => ({ toast: mockToast, toasts: [], dismiss: vi.fn() }),
}));
vi.mock("@/lib/actions/secret-rotation", () => ({ confirmSecretRotation: mockConfirm }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: mockRefresh }) }));

const base = { repositoryId: "repo-1", fingerprint: "fp-1", canTriage: true };

describe("RotationConfirmation", () => {
  beforeEach(() => vi.clearAllMocks());

  it("shows Rotation pending and keeps the button disabled until the note has 5 characters", () => {
    render(<RotationConfirmation {...base} state="pending" />);
    expect(screen.getByText("Rotation pending")).toBeInTheDocument();
    const button = screen.getByTestId("confirm-rotation-button");
    expect(button).toBeDisabled();
    fireEvent.change(screen.getByTestId("rotation-note"), { target: { value: "abcd" } });
    expect(button).toBeDisabled();
    fireEvent.change(screen.getByTestId("rotation-note"), { target: { value: "abcde" } });
    expect(button).toBeEnabled();
  });

  it("submits the note and refreshes on success", async () => {
    mockConfirm.mockResolvedValue({ ok: true });
    render(<RotationConfirmation {...base} state="pending" />);
    fireEvent.change(screen.getByTestId("rotation-note"), {
      target: { value: "Rotated in vault" },
    });
    fireEvent.click(screen.getByTestId("confirm-rotation-button"));
    await waitFor(() => expect(mockRefresh).toHaveBeenCalled());
    expect(mockConfirm).toHaveBeenCalledWith({
      repositoryId: "repo-1",
      fingerprint: "fp-1",
      note: "Rotated in vault",
    });
  });

  it("surfaces a refusal without refreshing", async () => {
    mockConfirm.mockResolvedValue({ ok: false, error: "Permission denied" });
    render(<RotationConfirmation {...base} state="pending" />);
    fireEvent.change(screen.getByTestId("rotation-note"), {
      target: { value: "Rotated in vault" },
    });
    fireEvent.click(screen.getByTestId("confirm-rotation-button"));
    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ variant: "destructive", description: "Permission denied" }),
      ),
    );
    expect(mockRefresh).not.toHaveBeenCalled();
  });

  it("is read-only without the triage permission", () => {
    render(<RotationConfirmation {...base} canTriage={false} state="pending" />);
    expect(screen.queryByTestId("confirm-rotation-button")).toBeNull();
    expect(screen.getByText(/Read-only view/)).toBeInTheDocument();
  });

  it("shows who confirmed, when, and the note after confirmation", () => {
    render(
      <RotationConfirmation
        {...base}
        state="confirmed"
        confirmedBy="Ada"
        confirmedAt="2026-12-07T10:00:00.000Z"
        note="Rotated in vault"
      />,
    );
    expect(screen.getByText("Rotation confirmed")).toBeInTheDocument();
    expect(screen.getByText(/Confirmed by Ada/)).toBeInTheDocument();
    expect(screen.getByText("Rotated in vault")).toBeInTheDocument();
    expect(screen.queryByTestId("confirm-rotation-button")).toBeNull();
  });
});
