/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import ReportDetectorIssueDialog from "./report-detector-issue-dialog";

describe("ReportDetectorIssueDialog (#3079)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("prepares an anonymized report with rule ID and masked context, sends nothing automatically, and lets users edit before opening the prefilled link", () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const rawSecret = "ghp_TopSecretLeakToken1234567890abcd";

    render(
      <ReportDetectorIssueDialog
        finding={{
          type: "SECRET",
          severity: "CRITICAL",
          cwe: "CWE-798",
          complianceTags: ["RULE:SEC_GIT_TOKEN"],
          fileLocation: "services/payments/stripe.ts",
          codeSnippet: `const ghToken = "${rawSecret}";`,
          isPrivateRepo: false,
        }}
      />,
    );

    // Nothing sent automatically before or on trigger click
    expect(fetchSpy).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId("report-detector-issue-button"));

    expect(screen.getByTestId("report-detector-issue-dialog")).toBeInTheDocument();
    expect(screen.getByTestId("detector-rule-badge")).toHaveTextContent("Rule: SEC_GIT_TOKEN");
    expect(screen.getByTestId("detector-language-badge")).toHaveTextContent("Language: typescript");

    // Public repo should NOT display the private repository extra warning
    expect(screen.queryByTestId("private-repo-warning")).not.toBeInTheDocument();

    const titleInput = screen.getByTestId("detector-issue-title-input") as HTMLInputElement;
    const bodyInput = screen.getByTestId("detector-issue-body-input") as HTMLTextAreaElement;

    expect(bodyInput.value).toContain("SEC_GIT_TOKEN");
    expect(bodyInput.value).not.toContain(rawSecret);
    expect(bodyInput.value).not.toContain("payments");

    // Edit title and body before submitting via prefilled GitHub issue link
    fireEvent.change(titleInput, {
      target: { value: "[Detector Feedback] SEC_GIT_TOKEN false positive in test fixture" },
    });
    fireEvent.change(bodyInput, {
      target: { value: `${bodyInput.value}\nVerified synthetic fixture in test helper.` },
    });

    const issueLink = screen.getByTestId("open-prefilled-issue-link") as HTMLAnchorElement;
    expect(issueLink.tagName).toBe("A");
    expect(issueLink).toHaveAttribute("target", "_blank");
    expect(issueLink).toHaveAttribute("rel", "noopener noreferrer");

    const parsedUrl = new URL(issueLink.href);
    expect(parsedUrl.origin).toBe("https://github.com");
    expect(parsedUrl.pathname).toBe("/GauravKarakoti/SecureFlow/issues/new");
    expect(parsedUrl.searchParams.get("title")).toBe(
      "[Detector Feedback] SEC_GIT_TOKEN false positive in test fixture",
    );
    expect(parsedUrl.searchParams.get("body")).toContain(
      "Verified synthetic fixture in test helper.",
    );
    expect(parsedUrl.searchParams.get("body")).not.toContain(rawSecret);

    // Still zero automatic network requests
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("shows an extra warning when the finding originates from a private repository", () => {
    render(
      <ReportDetectorIssueDialog
        finding={{
          type: "VULNERABILITY",
          severity: "HIGH",
          cwe: "CWE-601",
          tag: "SEC_SPRING_OPEN_REDIRECT",
          fileLocation: "src/main/java/RedirectController.java",
          codeSnippet: 'return "redirect:" + target;',
          isPrivateRepo: true,
        }}
      />,
    );

    fireEvent.click(screen.getByTestId("report-detector-issue-button"));

    const warning = screen.getByTestId("private-repo-warning");
    expect(warning).toBeInTheDocument();
    expect(warning).toHaveAttribute("role", "alert");
    expect(warning).toHaveTextContent(/private repository/i);
  });

  it("warns and lets the user re-mask if an unmasked secret is typed during editing", () => {
    render(
      <ReportDetectorIssueDialog
        finding={{
          type: "SECRET",
          severity: "HIGH",
          fileLocation: "config.py",
          codeSnippet: "TOKEN = '[REDACTED_BY_THE_PROFESSOR]'",
          isPrivateRepo: false,
        }}
      />,
    );

    fireEvent.click(screen.getByTestId("report-detector-issue-button"));

    expect(screen.queryByTestId("draft-secret-warning")).not.toBeInTheDocument();

    const bodyInput = screen.getByTestId("detector-issue-body-input") as HTMLTextAreaElement;
    const rawKey = "ghp_TypedAccidentally1234567890abcdef";
    fireEvent.change(bodyInput, { target: { value: `Accidental paste ${rawKey}` } });

    expect(screen.getByTestId("draft-secret-warning")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Mask secrets" }));

    expect(bodyInput.value).not.toContain(rawKey);
    expect(screen.queryByTestId("draft-secret-warning")).not.toBeInTheDocument();
  });
});
