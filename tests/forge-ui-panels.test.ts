/**
 * @vitest-environment jsdom
 */
import fs from "node:fs";
import path from "node:path";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

const { mockInvoke, mockRender } = vi.hoisted(() => ({
  mockInvoke: vi.fn(),
  mockRender: vi.fn(),
}));

vi.mock("@forge/bridge", () => ({
  invoke: mockInvoke,
}));

vi.mock("@forge/react", () => {
  const wrap = (tag: string, testPrefix: string) => {
    const Comp = ({
      children,
      title,
      header,
      description,
      primaryAction,
      secondaryAction,
      text,
      appearance,
      href,
      onClick,
      onSubmit,
      onChange,
      rows,
      isDisabled,
      type,
      value,
      id,
      name,
    }: Record<string, unknown>) => {
      if (tag === "EmptyState") {
        return React.createElement(
          "section",
          { "data-component": testPrefix },
          React.createElement("h4", null, String(header ?? "")),
          description ? React.createElement("p", null, description as React.ReactNode) : null,
          primaryAction as React.ReactNode,
          secondaryAction as React.ReactNode,
        );
      }
      if (tag === "SectionMessage") {
        return React.createElement(
          "aside",
          { "data-component": testPrefix, "data-appearance": String(appearance ?? "") },
          title ? React.createElement("strong", null, String(title)) : null,
          children as React.ReactNode,
        );
      }
      if (tag === "DynamicTable") {
        const safeRows = Array.isArray(rows) ? rows : [];
        return React.createElement(
          "table",
          { "data-component": testPrefix },
          React.createElement(
            "tbody",
            null,
            safeRows.map(
              (
                row: { key?: string; cells?: Array<{ key?: string; content?: unknown }> },
                rIdx: number,
              ) =>
                React.createElement(
                  "tr",
                  { key: row.key ?? `r-${rIdx}` },
                  (row.cells ?? []).map((cell, cIdx) =>
                    React.createElement(
                      "td",
                      { key: cell.key ?? `c-${cIdx}` },
                      cell.content as React.ReactNode,
                    ),
                  ),
                ),
            ),
          ),
        );
      }
      if (tag === "Tag") {
        return React.createElement("span", { "data-component": testPrefix }, String(text ?? ""));
      }
      if (tag === "Button" || tag === "LoadingButton") {
        return React.createElement(
          "button",
          {
            type: (type as "button" | "submit" | "reset") ?? "button",
            disabled: Boolean(isDisabled),
            onClick: onClick as React.MouseEventHandler,
          },
          children as React.ReactNode,
        );
      }
      if (tag === "Form") {
        return React.createElement(
          "form",
          {
            onSubmit: (e: React.FormEvent) => {
              e.preventDefault();
              if (typeof onSubmit === "function") onSubmit(e);
            },
          },
          children as React.ReactNode,
        );
      }
      if (tag === "Textfield") {
        return React.createElement("input", {
          id: id as string,
          name: name as string,
          value: String(value ?? ""),
          onChange: onChange as React.ChangeEventHandler,
        });
      }
      if (tag === "Link") {
        return React.createElement("a", { href: String(href ?? "") }, children as React.ReactNode);
      }
      if (tag === "Spinner") {
        return React.createElement("div", { role: "progressbar" }, "Loading");
      }
      return React.createElement(
        "div",
        {
          "data-component": testPrefix,
          "data-appearance": appearance ? String(appearance) : undefined,
        },
        children as React.ReactNode,
      );
    };
    Comp.displayName = tag;
    return Comp;
  };

  return {
    default: { render: mockRender },
    Box: wrap("Box", "Box"),
    Button: wrap("Button", "Button"),
    DynamicTable: wrap("DynamicTable", "DynamicTable"),
    EmptyState: wrap("EmptyState", "EmptyState"),
    ErrorMessage: wrap("ErrorMessage", "ErrorMessage"),
    Form: wrap("Form", "Form"),
    FormFooter: wrap("FormFooter", "FormFooter"),
    Heading: wrap("Heading", "Heading"),
    HelperMessage: wrap("HelperMessage", "HelperMessage"),
    Inline: wrap("Inline", "Inline"),
    Label: wrap("Label", "Label"),
    Link: wrap("Link", "Link"),
    LoadingButton: wrap("LoadingButton", "LoadingButton"),
    Lozenge: wrap("Lozenge", "Lozenge"),
    SectionMessage: wrap("SectionMessage", "SectionMessage"),
    Spinner: wrap("Spinner", "Spinner"),
    Stack: wrap("Stack", "Stack"),
    Strong: wrap("Strong", "Strong"),
    Tab: wrap("Tab", "Tab"),
    TabList: wrap("TabList", "TabList"),
    TabPanel: wrap("TabPanel", "TabPanel"),
    Tabs: wrap("Tabs", "Tabs"),
    Tag: wrap("Tag", "Tag"),
    TagGroup: wrap("TagGroup", "TagGroup"),
    Text: wrap("Text", "Text"),
    Textfield: wrap("Textfield", "Textfield"),
  };
});

import ContextGraphView, {
  PanelErrorBoundary,
} from "../forge/SecureFlow/src/frontend/components/ContextGraphView.jsx";
import { JiraIssuePanel } from "../forge/SecureFlow/src/frontend/jira-issue-panel.jsx";
import { ConfluenceByline } from "../forge/SecureFlow/src/frontend/confluence-byline.jsx";

describe("Forge UI Kit fallback and error states (#2459)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("enforces @forge/react UI Kit components only (no raw DOM elements) across Forge JSX files", () => {
    const files = [
      "forge/SecureFlow/src/frontend/components/ContextGraphView.jsx",
      "forge/SecureFlow/src/frontend/jira-issue-panel.jsx",
      "forge/SecureFlow/src/frontend/confluence-byline.jsx",
    ];
    for (const rel of files) {
      const content = fs.readFileSync(path.resolve(process.cwd(), rel), "utf8");
      expect(content).not.toMatch(/<(div|span|p|h1|h2|h3|table|tr|td|strong)\b/);
    }
  });

  it("renders initial error state on resolver rejection and recovers cleanly on Retry", async () => {
    mockInvoke.mockRejectedValueOnce(new Error("Forge resolver timeout")).mockResolvedValueOnce({
      ok: true,
      target: "SEC-10",
      teamworkGraph: {
        status: "ok",
        entityRef: "SEC-10",
        goals: [],
        relatedIssues: [{ key: "SEC-11", status: "Open", relationship: "blocks", summary: "Fix" }],
        decisionDocs: [],
        deployments: [],
        contributors: [],
        diagnostics: { partialFailures: [], missingScopes: [] },
      },
      securityFindings: { status: "empty", findings: [] },
      analysis: {
        recommendedGate: "HOLD_FOR_REVIEW",
        riskScore: 25,
        riskLevel: "MEDIUM",
        reasons: ["Open blocker SEC-11"],
      },
      config: { baseUrl: "https://secureflow.example.test", queryKey: "", repositoryId: "" },
    });

    render(
      React.createElement(ContextGraphView, { product: "jira", resolverMethod: "getIssueContext" }),
    );

    expect(await screen.findByText("Unable to load SecureFlow context")).toBeInTheDocument();
    expect(screen.getByText("Forge resolver timeout")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));

    expect(await screen.findByText("Workflow Verdict: HOLD_FOR_REVIEW")).toBeInTheDocument();
    expect(screen.getByText("SEC-11")).toBeInTheDocument();
  });

  it("handles null/malformed resolver responses without crashing", async () => {
    mockInvoke.mockResolvedValueOnce(null);

    render(
      React.createElement(ContextGraphView, { product: "jira", resolverMethod: "getIssueContext" }),
    );

    expect(await screen.findByText("Unable to load SecureFlow context")).toBeInTheDocument();
    expect(
      screen.getByText("Received an empty or malformed response from SecureFlow resolver."),
    ).toBeInTheDocument();
  });

  it("surfaces graph error, rate_limited, permission_denied, missing context, and findings unavailable banners", async () => {
    mockInvoke.mockResolvedValueOnce({
      ok: true,
      target: "",
      missingContext: true,
      teamworkGraph: {
        status: "error",
        goals: [null],
        relatedIssues: [null],
        decisionDocs: [null],
        deployments: [null],
        contributors: [null],
        diagnostics: {
          partialFailures: ["Teamwork Graph upstream HTTP 500"],
          missingScopes: ["read:graph:goal:atlassian"],
        },
      },
      securityFindings: {
        status: "rate_limited",
        message: "SecureFlow API rate limit exceeded. Retry shortly.",
        findings: [null],
      },
      analysis: {
        recommendedGate: "REQUIRE_REVIEW",
        riskScore: 10,
        riskLevel: "LOW",
        reasons: [],
      },
    });

    render(
      React.createElement(ContextGraphView, {
        product: "confluence",
        resolverMethod: "getConfluenceContext",
      }),
    );

    expect(await screen.findByText("Missing issue or page context")).toBeInTheDocument();
    expect(screen.getByText("Missing Teamwork Graph or product permissions")).toBeInTheDocument();
    expect(screen.getByText("Teamwork Graph context unavailable")).toBeInTheDocument();
    expect(screen.getByText("Teamwork Graph upstream HTTP 500")).toBeInTheDocument();
    expect(screen.getAllByText("SecureFlow findings unavailable").length).toBeGreaterThanOrEqual(1);
    expect(
      screen.getByText("No specific risk signals were reported for this context."),
    ).toBeInTheDocument();
  });

  it("keeps Settings reachable from EmptyState via Configure Settings and handles push/save errors", async () => {
    mockInvoke.mockImplementation(async (method: string) => {
      if (method === "pushContextNode") {
        return { ok: false, error: "Validation error: missing scope" };
      }
      if (method === "saveConfig") {
        return { ok: false, error: "SecureFlow API URL must use HTTPS" };
      }
      return {
        ok: true,
        target: "SEC-50",
        teamworkGraph: {
          status: "empty",
          entityRef: "SEC-50",
          goals: [],
          relatedIssues: [],
          decisionDocs: [],
          deployments: [],
          contributors: [],
          diagnostics: {},
        },
        securityFindings: { status: "unconfigured", findings: [], message: "Not configured" },
        analysis: {
          recommendedGate: "CLEAR_TO_PROCEED",
          riskScore: 0,
          riskLevel: "LOW",
          reasons: [],
        },
      };
    });

    render(
      React.createElement(ContextGraphView, { product: "jira", resolverMethod: "getIssueContext" }),
    );

    expect(
      await screen.findByText("No connected Teamwork Graph edges yet (Jira)"),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Configure Settings" }));
    expect(
      await screen.findByRole("button", { name: "Save Integration Settings" }),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Push Context to Graph" }));
    expect(await screen.findByText("Context push completed with warnings")).toBeInTheDocument();
    expect(screen.getByText(/Validation error: missing scope/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Save Integration Settings" }));
    expect(await screen.findByText("SecureFlow API URL must use HTTPS")).toBeInTheDocument();
  });

  it("renders JiraIssuePanel and ConfluenceByline and catches render exceptions in PanelErrorBoundary", async () => {
    mockInvoke.mockResolvedValue({
      ok: true,
      target: "SEC-99",
      teamworkGraph: { status: "empty", entityRef: "SEC-99" },
      securityFindings: { status: "empty", findings: [] },
      analysis: {
        recommendedGate: "CLEAR_TO_PROCEED",
        riskScore: 0,
        riskLevel: "LOW",
        reasons: [],
      },
    });

    const jiraView = render(React.createElement(JiraIssuePanel));
    expect(
      await screen.findByText("No connected Teamwork Graph edges yet (Jira)"),
    ).toBeInTheDocument();
    jiraView.unmount();

    const confView = render(React.createElement(ConfluenceByline));
    expect(
      await screen.findByText("No connected Teamwork Graph edges yet (Confluence)"),
    ).toBeInTheDocument();
    confView.unmount();

    const spyConsole = vi.spyOn(console, "error").mockImplementation(() => {});
    let shouldThrow = true;
    function FlakyPanelChild() {
      if (shouldThrow) {
        throw new Error("Simulated panel render crash");
      }
      return React.createElement("div", null, "Recovered child");
    }

    render(
      React.createElement(
        PanelErrorBoundary,
        { product: "jira" },
        React.createElement(FlakyPanelChild),
      ),
    );

    expect(screen.getByText("SecureFlow Jira issue panel error")).toBeInTheDocument();
    expect(screen.getByText("Simulated panel render crash")).toBeInTheDocument();

    shouldThrow = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry Panel" }));
    expect(await screen.findByText("Recovered child")).toBeInTheDocument();
    spyConsole.mockRestore();
  });

  it("handles partial rateLimited diagnostics, missing findings status, and malformed nextSteps/pushedTargets safely", async () => {
    mockInvoke.mockImplementation(async (method: string) => {
      if (method === "pushContextNode") {
        return { ok: false, pushedTargets: "corrupt-non-array", error: "Partial failure" };
      }
      return {
        ok: true,
        target: "SEC-701",
        teamworkGraph: {
          status: "partial",
          entityRef: "SEC-701",
          goals: [],
          relatedIssues: [
            { key: "SEC-702", status: "Open", relationship: "blocks", summary: "Blocker" },
          ],
          decisionDocs: [],
          deployments: [],
          contributors: [],
          diagnostics: {
            rateLimited: true,
            retryAfterSeconds: 12,
            partialFailures: ["Teamwork Graph throttled (429)"],
            missingScopes: [],
          },
        },
        securityFindings: { findings: [] },
        analysis: {
          recommendedGate: "REQUIRE_REVIEW",
          riskScore: 20,
          riskLevel: "MEDIUM",
          reasons: ["Teamwork Graph partially throttled"],
          nextSteps: "malformed-string-instead-of-array",
        },
      };
    });

    render(
      React.createElement(ContextGraphView, { product: "jira", resolverMethod: "getIssueContext" }),
    );

    expect(
      await screen.findByText("Atlassian Teamwork Graph rate limit reached"),
    ).toBeInTheDocument();
    expect(screen.getByText(/Retry in 12s/)).toBeInTheDocument();
    expect(
      screen.getByText("Security findings status is unavailable or not yet configured."),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Push Context to Graph" }));
    expect(await screen.findByText("Context push completed with warnings")).toBeInTheDocument();
    expect(screen.getByText(/Targets updated: none\./)).toBeInTheDocument();
  });
});
