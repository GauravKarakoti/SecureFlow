/**
 * @vitest-environment jsdom
 */
import React from "react";
import { describe, it, expect, vi, beforeAll, beforeEach } from "vitest";
import { render, screen, waitFor, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { PolicyEditModal } from "./policy-edit-modal";

const mockToast = vi.hoisted(() => vi.fn());
const mockEditPolicy = vi.hoisted(() => vi.fn());

vi.mock("@/hooks/use-toast", () => ({
  useToast: () => ({ toast: mockToast }),
}));

vi.mock("./actions", () => ({
  editPolicy: mockEditPolicy,
}));

beforeAll(() => {
  global.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
});

describe("PolicyEditModal - Preview Impact (#1892)", () => {
  const defaultProps = {
    policyId: "tpl-1",
    policyName: "Block Secrets",
    currentDescription: "Block hardcoded secrets and tokens in PR code changes",
    currentSeverity: "HIGH",
    isOpen: true,
    onClose: vi.fn(),
  };

  beforeEach(() => {
    vi.clearAllMocks();
    global.fetch = vi.fn();
  });

  it("renders the Preview Impact button", () => {
    render(<PolicyEditModal {...defaultProps} />);
    expect(screen.getByTestId("preview-impact-button")).toBeInTheDocument();
  });

  it("disables Preview Impact button when description is empty", async () => {
    render(<PolicyEditModal {...defaultProps} currentDescription="" />);
    const previewBtn = screen.getByTestId("preview-impact-button");
    expect(previewBtn).toBeDisabled();
  });

  it("shows a clear message when too little history exists", async () => {
    vi.mocked(global.fetch).mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        ok: true,
        hasHistory: false,
        message:
          "Too little history exists for a meaningful preview. Run repository scans to generate historical scan data.",
        replayedScans: 0,
        totalTokens: 0,
        severityComparison: {
          CRITICAL: { unchanged: 0, newCount: 0, removedCount: 0, netChange: 0 },
          HIGH: { unchanged: 0, newCount: 0, removedCount: 0, netChange: 0 },
          MEDIUM: { unchanged: 0, newCount: 0, removedCount: 0, netChange: 0 },
          LOW: { unchanged: 0, newCount: 0, removedCount: 0, netChange: 0 },
          INFO: { unchanged: 0, newCount: 0, removedCount: 0, netChange: 0 },
          TOTAL: { unchanged: 0, newCount: 0, removedCount: 0, netChange: 0 },
        },
        findings: { new: [], removed: [], unchanged: [] },
      }),
    } as Response);

    render(<PolicyEditModal {...defaultProps} />);
    const previewBtn = screen.getByTestId("preview-impact-button");
    await userEvent.click(previewBtn);

    await waitFor(() => {
      expect(screen.getByTestId("preview-empty-history")).toBeInTheDocument();
    });

    expect(global.fetch).toHaveBeenCalledWith(
      "/api/policies/preview-impact",
      expect.objectContaining({
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          templateId: "tpl-1",
          draftDescription: "Block hardcoded secrets and tokens in PR code changes",
          draftSeverity: "HIGH",
        }),
      }),
    );

    expect(
      screen.getAllByText(/Too little history exists for a meaningful preview/i).length,
    ).toBeGreaterThan(0);
  });

  it("renders comparison table and findings breakdown when history exists", async () => {
    vi.mocked(global.fetch).mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        ok: true,
        hasHistory: true,
        replayedScans: 8,
        totalTokens: 4200,
        severityComparison: {
          CRITICAL: { unchanged: 0, newCount: 1, removedCount: 0, netChange: 1 },
          HIGH: { unchanged: 3, newCount: 0, removedCount: 1, netChange: -1 },
          MEDIUM: { unchanged: 0, newCount: 0, removedCount: 0, netChange: 0 },
          LOW: { unchanged: 0, newCount: 0, removedCount: 0, netChange: 0 },
          INFO: { unchanged: 0, newCount: 0, removedCount: 0, netChange: 0 },
          TOTAL: { unchanged: 3, newCount: 1, removedCount: 1, netChange: 0 },
        },
        findings: {
          new: [
            {
              type: "Secret",
              severity: "CRITICAL",
              description: "Hardcoded production private key in config.ts",
              fileLocation: "config.ts",
              lineStart: 12,
              status: "NEW",
            },
          ],
          removed: [
            {
              type: "Secret",
              severity: "HIGH",
              description: "Old secret format no longer flagged",
              fileLocation: "api.ts",
              lineStart: 5,
              status: "REMOVED",
            },
          ],
          unchanged: [],
        },
      }),
    } as Response);

    render(<PolicyEditModal {...defaultProps} />);
    const previewBtn = screen.getByTestId("preview-impact-button");
    await userEvent.click(previewBtn);

    await waitFor(() => {
      expect(screen.getByTestId("preview-impact-result")).toBeInTheDocument();
      expect(screen.getByTestId("severity-comparison-table")).toBeInTheDocument();
    });

    expect(screen.getByText(/8 scans replayed/i)).toBeInTheDocument();
    expect(screen.getByText("Hardcoded production private key in config.ts")).toBeInTheDocument();
    expect(screen.getByText("Old secret format no longer flagged")).toBeInTheDocument();
  });

  it("shows inline field error next to description when empty or over max length (#2539)", async () => {
    render(<PolicyEditModal {...defaultProps} currentDescription="" />);

    fireEvent.click(screen.getByTestId("save-policy-edit-button"));
    await waitFor(() => {
      expect(screen.getByTestId("edit-policy-description-error")).toHaveTextContent(
        "Policy description cannot be empty",
      );
      expect(screen.getByTestId("edit-policy-description-input")).toHaveAttribute(
        "aria-invalid",
        "true",
      );
    });
    expect(mockEditPolicy).not.toHaveBeenCalled();

    fireEvent.change(screen.getByTestId("edit-policy-description-input"), {
      target: { value: "d".repeat(4097) },
    });
    fireEvent.click(screen.getByTestId("save-policy-edit-button"));
    await waitFor(() => {
      expect(screen.getByTestId("edit-policy-description-error")).toHaveTextContent(
        "Policy description cannot exceed 4096 characters",
      );
    });
      
    expect(mockEditPolicy).not.toHaveBeenCalled();
  });
    
  it("opens inline Test Policy panel bound to current draft and renders mocked finding without saving", async () => {
    vi.mocked(global.fetch).mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        success: true,
        persisted: false,
        githubPosted: false,
        findingsCount: 1,
        findings: [
          {
            type: "Secret",
            severity: "HIGH",
            confidence: "HIGH",
            description: "Detected hardcoded secret assignment",
            explanation: "API token literal matched custom draft rule",
            remediation: "Load credentials from environment variables.",
            codeSnippet: 'const apiToken = "sec_test_123";',
            cwe: "CWE-798",
            fileLocation: "example.ts",
            lineStart: 1,
          },
        ],
      }),
    } as Response);

    render(<PolicyEditModal {...defaultProps} />);

    const toggleBtn = screen.getByTestId("toggle-editor-test-policy");
    await userEvent.click(toggleBtn);

    expect(screen.getByTestId("editor-test-policy-section")).toBeInTheDocument();

    const descTextarea = screen.getByTestId("edit-policy-description-input");
    await userEvent.clear(descTextarea);
    await userEvent.type(descTextarea, "Catch hardcoded API tokens in TS files");

    await userEvent.type(screen.getByLabelText("Code snippet"), 'const apiToken = "sec_test_123";');
    const buttons = screen.getAllByRole("button", { name: /Test Policy/i });
    await userEvent.click(buttons[buttons.length - 1]);

    await waitFor(() => {
      expect(global.fetch).toHaveBeenCalledWith(
        "/api/policies/test",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({
            policyDescription: "Catch hardcoded API tokens in TS files",
            snippet: 'const apiToken = "sec_test_123";',
            filename: "example.ts",
            policyName: "Block Secrets",
            policySeverity: "HIGH",
          }),
        }),
      );
      expect(screen.getByText("Detected hardcoded secret assignment")).toBeInTheDocument();
      expect(screen.getByText("CWE-798")).toBeInTheDocument();
      expect(screen.getByText("Load credentials from environment variables.")).toBeInTheDocument();
    });

    expect(mockEditPolicy).not.toHaveBeenCalled();
  });
});
