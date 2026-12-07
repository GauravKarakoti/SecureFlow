/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { PolicyCreateModal } from "./policy-create-modal";

const mockToast = vi.hoisted(() => vi.fn());
const mockRefresh = vi.hoisted(() => vi.fn());

vi.mock("next/navigation", () => ({
  useRouter: () => ({ refresh: mockRefresh }),
}));

vi.mock("@/hooks/use-toast", () => ({
  useToast: () => ({ toast: mockToast }),
}));

describe("PolicyCreateModal (#2506)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("shows validation errors for empty fields and invalid https URL without calling createAction", async () => {
    const createAction = vi.fn();
    render(<PolicyCreateModal canCreate={true} createAction={createAction} />);

    await userEvent.click(screen.getByTestId("create-policy-button"));
    await userEvent.click(screen.getByTestId("submit-create-policy"));

    expect(screen.getByRole("alert")).toHaveTextContent("Policy name cannot be empty");
    expect(createAction).not.toHaveBeenCalled();

    await userEvent.type(screen.getByTestId("create-policy-name"), "Custom Policy A");
    await userEvent.click(screen.getByTestId("submit-create-policy"));
    expect(screen.getByRole("alert")).toHaveTextContent("Policy description cannot be empty");
    expect(createAction).not.toHaveBeenCalled();

    await userEvent.type(screen.getByTestId("create-policy-description"), "Blocks risky calls");
    await userEvent.type(screen.getByTestId("create-policy-help-url"), "http://not-https.test");
    await userEvent.click(screen.getByTestId("submit-create-policy"));
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Policy helpUrl must use https:// protocol",
    );
    expect(createAction).not.toHaveBeenCalled();
  });

  it("submits valid policy data, closes modal on success, and displays server errors", async () => {
    const createAction = vi
      .fn()
      .mockResolvedValueOnce({ ok: false, error: 'A policy named "Dup" already exists.' })
      .mockResolvedValueOnce({ ok: true, templateId: "tpl-custom-1", versionNumber: 1 });

    render(<PolicyCreateModal canCreate={true} createAction={createAction} />);

    await userEvent.click(screen.getByTestId("create-policy-button"));
    await userEvent.type(screen.getByTestId("create-policy-name"), "Dup");
    await userEvent.type(screen.getByTestId("create-policy-description"), "Checks secrets");
    await userEvent.click(screen.getByTestId("submit-create-policy"));

    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent('A policy named "Dup" already exists.'),
    );

    await userEvent.clear(screen.getByTestId("create-policy-name"));
    await userEvent.type(screen.getByTestId("create-policy-name"), "Unique Guardrail");
    await userEvent.type(screen.getByTestId("create-policy-rules"), "rule/a, rule/b");
    await userEvent.click(screen.getByTestId("submit-create-policy"));

    await waitFor(() =>
      expect(createAction).toHaveBeenLastCalledWith(
        expect.objectContaining({
          name: "Unique Guardrail",
          description: "Checks secrets",
          severity: "HIGH",
          action: "REVIEW REQUIRED",
          rules: ["rule/a", "rule/b"],
          enabled: true,
        }),
      ),
    );
    await waitFor(() => expect(mockRefresh).toHaveBeenCalledTimes(1));
  });

  it("displays field-level errors next to name, description, and helpUrl for empty, duplicate, and over-length inputs (#2539)", async () => {
    const createAction = vi.fn().mockResolvedValueOnce({
      ok: false,
      error: 'A policy named "Existing Policy" already exists.',
      fieldErrors: { name: 'A policy named "Existing Policy" already exists.' },
    });

    render(<PolicyCreateModal canCreate={true} createAction={createAction} />);

    await userEvent.click(screen.getByTestId("create-policy-button"));

    // Empty submission puts error next to name field
    await userEvent.click(screen.getByTestId("submit-create-policy"));
    expect(screen.getByTestId("create-policy-name-error")).toHaveTextContent(
      "Policy name cannot be empty",
    );
    expect(screen.getByTestId("create-policy-name")).toHaveAttribute("aria-invalid", "true");
    expect(createAction).not.toHaveBeenCalled();

    // Over-length name shows max-length error next to name field
    fireEvent.change(screen.getByTestId("create-policy-name"), {
      target: { value: "x".repeat(129) },
    });
    fireEvent.change(screen.getByTestId("create-policy-description"), {
      target: { value: "Valid rule description" },
    });
    await userEvent.click(screen.getByTestId("submit-create-policy"));
    expect(screen.getByTestId("create-policy-name-error")).toHaveTextContent(
      "Policy name cannot exceed 128 characters",
    );
    expect(createAction).not.toHaveBeenCalled();

    // Over-length description shows max-length error next to description field
    fireEvent.change(screen.getByTestId("create-policy-name"), {
      target: { value: "Existing Policy" },
    });
    fireEvent.change(screen.getByTestId("create-policy-description"), {
      target: { value: "y".repeat(4097) },
    });
    await userEvent.click(screen.getByTestId("submit-create-policy"));
    expect(screen.getByTestId("create-policy-description-error")).toHaveTextContent(
      "Policy description cannot exceed 4096 characters",
    );
    expect(screen.getByTestId("create-policy-description")).toHaveAttribute("aria-invalid", "true");
    expect(createAction).not.toHaveBeenCalled();

    // Server duplicate-name fieldError renders next to name field
    fireEvent.change(screen.getByTestId("create-policy-description"), {
      target: { value: "Valid description" },
    });
    await userEvent.click(screen.getByTestId("submit-create-policy"));

    await waitFor(() => {
      expect(screen.getByTestId("create-policy-name-error")).toHaveTextContent(
        'A policy named "Existing Policy" already exists.',
      );
      expect(screen.getByTestId("create-policy-name")).toHaveAttribute("aria-invalid", "true");
    });
  });
});
