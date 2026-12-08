/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import axe from "axe-core";
import React from "react";
import { CopyFindingSummaryButton } from "./copy-finding-summary-button";

describe("CopyFindingSummaryButton Component (#2589)", () => {
  const originalClipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");
  const originalExecCommand = document.execCommand;

  const sampleFinding = {
    type: "SECRET",
    severity: "CRITICAL",
    fileLocation: "src/config/keys.ts",
    lineStart: 14,
    lineEnd: 14,
    cwe: "CWE-798",
    presetName: "Secret Hygiene",
    remediation: "Remove the hardcoded secret and load it from environment variables.",
    codeSnippet: 'const apiKey = "sk-ant-api03-abcdef1234567890abcdef12345678901234";',
  };

  beforeEach(() => {
    vi.clearAllMocks();
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: vi.fn().mockResolvedValue(undefined),
      },
    });
  });

  afterEach(() => {
    if (originalClipboardDescriptor) {
      Object.defineProperty(navigator, "clipboard", originalClipboardDescriptor);
    } else {
      delete (navigator as { clipboard?: unknown }).clipboard;
    }
    document.execCommand = originalExecCommand;
  });

  it("copies plain-text summary without snippet by default and announces confirmation to screen readers", async () => {
    render(<CopyFindingSummaryButton finding={sampleFinding} />);

    const checkbox = screen.getByRole("checkbox", { name: "Include code snippet" });
    expect(checkbox).toHaveAttribute("data-state", "unchecked");

    const copyBtn = screen.getByRole("button", {
      name: "Copy summary for SECRET in src/config/keys.ts",
    });
    fireEvent.click(copyBtn);

    await waitFor(() => {
      expect(screen.getByText("Copied")).toBeInTheDocument();
    });

    expect(navigator.clipboard.writeText).toHaveBeenCalledTimes(1);
    const copiedText = (navigator.clipboard.writeText as ReturnType<typeof vi.fn>).mock
      .calls[0]?.[0] as string;

    expect(copiedText).toContain("Policy: Secret Hygiene (SECRET, CWE-798)");
    expect(copiedText).toContain("File: src/config/keys.ts:14");
    expect(copiedText).toContain("Severity: CRITICAL");
    expect(copiedText).toContain(
      "Remediation: Remove the hardcoded secret and load it from environment variables.",
    );
    expect(copiedText).not.toContain("Code Snippet:");
    expect(copiedText).not.toContain("sk-ant-api03");

    const liveRegion = screen.getByRole("status");
    expect(liveRegion).toHaveAttribute("aria-live", "polite");
    expect(liveRegion).toHaveTextContent("Finding summary copied to clipboard.");
  });

  it("includes masked code snippet only when user explicitly opts in", async () => {
    render(<CopyFindingSummaryButton finding={sampleFinding} />);

    const checkbox = screen.getByRole("checkbox", { name: "Include code snippet" });
    fireEvent.click(checkbox);
    expect(checkbox).toHaveAttribute("data-state", "checked");

    const copyBtn = screen.getByRole("button", {
      name: "Copy summary for SECRET in src/config/keys.ts",
    });
    fireEvent.click(copyBtn);

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        "Finding summary with code snippet copied to clipboard.",
      );
    });

    const copiedText = (navigator.clipboard.writeText as ReturnType<typeof vi.fn>).mock
      .calls[0]?.[0] as string;
    expect(copiedText).toContain("Code Snippet:");
    expect(copiedText).toContain("REDACTED");
    expect(copiedText).not.toContain("sk-ant-api03-abcdef1234567890abcdef12345678901234");
  });

  it("supports opting into code snippets via options popover in compact mode", async () => {
    render(<CopyFindingSummaryButton finding={sampleFinding} compact />);

    const optionsBtn = screen.getByRole("button", {
      name: "Copy summary options for src/config/keys.ts",
    });
    fireEvent.click(optionsBtn);

    const checkbox = await screen.findByRole("checkbox", { name: "Include code snippet" });
    fireEvent.click(checkbox);

    const copyBtn = screen.getByRole("button", {
      name: "Copy summary for SECRET in src/config/keys.ts",
    });
    fireEvent.click(copyBtn);

    await waitFor(() => {
      expect(navigator.clipboard.writeText).toHaveBeenCalledTimes(1);
    });

    const copiedText = (navigator.clipboard.writeText as ReturnType<typeof vi.fn>).mock
      .calls[0]?.[0] as string;
    expect(copiedText).toContain("Code Snippet:");
  });

  it("disables snippet toggle when no code snippet is present", () => {
    render(
      <CopyFindingSummaryButton
        finding={{
          ...sampleFinding,
          codeSnippet: null,
        }}
      />,
    );

    expect(screen.getByRole("checkbox", { name: "Include code snippet" })).toBeDisabled();
  });

  it("uses document.execCommand('copy') fallback when Clipboard API is unavailable", async () => {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: undefined,
    });
    const execCommand = vi.fn().mockReturnValue(true);
    document.execCommand = execCommand;

    render(<CopyFindingSummaryButton finding={sampleFinding} />);

    fireEvent.click(
      screen.getByRole("button", {
        name: "Copy summary for SECRET in src/config/keys.ts",
      }),
    );

    await waitFor(() => {
      expect(screen.getByText("Copied")).toBeInTheDocument();
    });
    expect(execCommand).toHaveBeenCalledWith("copy");
    expect(screen.getByRole("status")).toHaveTextContent("Finding summary copied to clipboard.");
  });

  it("displays Copy failed state and announces error when clipboard copy fails", async () => {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: vi.fn().mockRejectedValue(new Error("Permission denied")),
      },
    });
    (document as { execCommand?: unknown }).execCommand = undefined;

    render(<CopyFindingSummaryButton finding={sampleFinding} />);

    fireEvent.click(
      screen.getByRole("button", {
        name: "Copy summary for SECRET in src/config/keys.ts",
      }),
    );

    await waitFor(() => {
      expect(screen.getByText("Copy failed")).toBeInTheDocument();
    });
    expect(screen.getByRole("status")).toHaveTextContent(
      "Failed to copy finding summary. Please select and copy manually.",
    );
  });

  it("has no axe accessibility violations", async () => {
    const { container } = render(<CopyFindingSummaryButton finding={sampleFinding} />);

    const results = await axe.run(container, {
      rules: {
        "color-contrast": { enabled: false },
        region: { enabled: false },
      },
    });

    expect(results.violations).toEqual([]);
  });
});
