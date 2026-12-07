/**
 * @vitest-environment jsdom
 */
import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { TestPolicyPanel } from "./test-policy-panel";

const { mockToast } = vi.hoisted(() => ({
  mockToast: {
    error: vi.fn(),
    warning: vi.fn(),
    success: vi.fn(),
  },
}));

vi.mock("sonner", () => ({
  toast: mockToast,
}));

describe("TestPolicyPanel Component", () => {
  const policies = [
    {
      id: "pol-1",
      name: "No Secrets",
      description: "Disallows hardcoded tokens or API keys",
    },
    {
      id: "pol-2",
      name: "SQL Injection Guard",
      description: "Flags unparameterized database queries",
    },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    vi.restoreAllMocks();
  });

  it("renders with initial policy template pre-selected and empty snippet", () => {
    render(<TestPolicyPanel policies={policies} />);

    expect(screen.getByText("Test Policy (Playground)")).toBeInTheDocument();
    const descInput = screen.getByLabelText("Policy rule description") as HTMLInputElement;
    expect(descInput.value).toBe("Disallows hardcoded tokens or API keys");

    const snippetTextarea = screen.getByLabelText("Code snippet") as HTMLTextAreaElement;
    expect(snippetTextarea.value).toBe("");
  });

  it("shows an error toast if user clicks test with an empty snippet", async () => {
    render(<TestPolicyPanel policies={policies} />);

    const runBtn = screen.getByRole("button", { name: /Test Policy/i });
    expect(runBtn).toBeDisabled();
  });

  it("calls /api/policies/test and displays findings when match occurs", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        success: true,
        findingsCount: 1,
        findings: [
          {
            type: "Secret",
            severity: "CRITICAL",
            description: "Hardcoded API Token detected",
            fileLocation: "example.ts",
            lineStart: 1,
          },
        ],
      }),
    } as any);

    render(<TestPolicyPanel policies={policies} />);

    const snippetTextarea = screen.getByLabelText("Code snippet");
    await userEvent.type(snippetTextarea, "const apiKey = 'sk_test_123';");

    const runBtn = screen.getByRole("button", { name: /Test Policy/i });
    expect(runBtn).not.toBeDisabled();
    await userEvent.click(runBtn);

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        "/api/policies/test",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({
            policyDescription: "Disallows hardcoded tokens or API keys",
            snippet: "const apiKey = 'sk_test_123';",
            filename: "example.ts",
          }),
        }),
      );
    });

    await waitFor(() => {
      expect(screen.getByText("Hardcoded API Token detected")).toBeInTheDocument();
      expect(screen.getByText("Secret")).toBeInTheDocument();
      expect(mockToast.warning).toHaveBeenCalledWith(expect.stringContaining("Matched 1 finding"));
    });
  });

  it("displays clean state message when no findings are returned", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        success: true,
        findingsCount: 0,
        findings: [],
      }),
    } as any);

    render(<TestPolicyPanel policies={policies} />);

    const snippetTextarea = screen.getByLabelText("Code snippet");
    await userEvent.type(snippetTextarea, "const cleanNumber = 42;");

    const runBtn = screen.getByRole("button", { name: /Test Policy/i });
    await userEvent.click(runBtn);

    await waitFor(() => {
      expect(screen.getByText("No findings detected")).toBeInTheDocument();
      expect(mockToast.success).toHaveBeenCalledWith(
        expect.stringContaining("No violations found"),
      );
    });
  });

  it("allows switching between custom and built-in policies and displays line range & explanation", async () => {
    const mixedPolicies = [
      {
        id: "custom-1",
        name: "Custom Token Rule",
        description: "Detect custom internal tokens",
        isBuiltIn: false,
      },
      {
        id: "builtin-1",
        name: "SQL Injection Guard",
        description: "Flags unparameterized database queries",
        isBuiltIn: true,
      },
    ];

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        success: true,
        findingsCount: 1,
        findings: [
          {
            type: "Vulnerability",
            severity: "HIGH",
            description: "Raw SQL concatenation",
            explanation: "User input is concatenated directly into SQL query",
            fileLocation: "queries.ts",
            lineStart: 4,
            lineEnd: 6,
          },
        ],
      }),
    } as any);

    render(<TestPolicyPanel policies={mixedPolicies} />);

    const select = screen.getByLabelText("Select policy to test");
    await userEvent.selectOptions(select, "builtin-1");

    const descInput = screen.getByLabelText("Policy rule description") as HTMLInputElement;
    expect(descInput.value).toBe("Flags unparameterized database queries");

    const snippetTextarea = screen.getByLabelText("Code snippet");
    await userEvent.type(snippetTextarea, "db.query('SELECT * FROM users WHERE id=' + id);");

    await userEvent.click(screen.getByRole("button", { name: /Test Policy/i }));

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalled();
      expect(
        screen.getByText("User input is concatenated directly into SQL query"),
      ).toBeInTheDocument();
      expect(screen.getByText("in queries.ts:4-6")).toBeInTheDocument();
      expect(screen.getByRole("status", { name: /Severity: HIGH/i })).toHaveTextContent("HIGH:");
    });
  });

  it("displays inline error alert when API rejects with rate limit or validation error", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
      ok: false,
      status: 429,
      json: async () => ({
        error: "Rate limit exceeded. Please wait before testing another policy.",
      }),
    } as any);

    render(<TestPolicyPanel policies={policies} />);

    await userEvent.type(screen.getByLabelText("Code snippet"), "const x = 1;");
    await userEvent.click(screen.getByRole("button", { name: /Test Policy/i }));

    await waitFor(() => {
      const alert = screen.getByRole("alert");
      expect(alert).toHaveTextContent("Rate limit exceeded");
      expect(mockToast.error).toHaveBeenCalledWith(
        "Rate limit exceeded. Please wait before testing another policy.",
      );
    });
  });

  it("prevents submitting snippets exceeding 64 KB limit client-side", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    render(<TestPolicyPanel policies={policies} />);

    const snippetTextarea = screen.getByLabelText("Code snippet");
    fireEvent.change(snippetTextarea, { target: { value: "a".repeat(64 * 1024 + 5) } });

    await userEvent.click(screen.getByRole("button", { name: /Test Policy/i }));

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent("exceeds maximum length");
  });

  it("renders all real finding fields and supports draftPolicy mode for policy editor", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        success: true,
        persisted: false,
        githubPosted: false,
        findingsCount: 1,
        findings: [
          {
            type: "Vulnerability",
            severity: "CRITICAL",
            confidence: "HIGH",
            confidenceReason: "Direct sink reachability",
            description: "Raw SQL query built from request input",
            explanation: "User-supplied parameter flows directly into execute()",
            remediation: "Use prepared statements with bound parameters.",
            codeSnippet: "db.execute(`SELECT * FROM orders WHERE id=${id}`)",
            cwe: "CWE-89",
            fileLocation: "orders.ts",
            lineStart: 9,
            lineEnd: 11,
          },
        ],
      }),
    } as any);

    render(
      <TestPolicyPanel
        compact
        draftPolicy={{
          name: "SQL Injection Guard",
          description: "Block unparameterized SQL interpolation",
          severity: "CRITICAL",
        }}
      />,
    );

    expect(screen.getByText(/Testing draft policy: SQL Injection Guard/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Code snippet"), {
      target: { value: "db.execute(`SELECT * FROM orders WHERE id=${id}`)" },
    });
    await userEvent.click(screen.getByRole("button", { name: /Test Policy/i }));

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        "/api/policies/test",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({
            policyDescription: "Block unparameterized SQL interpolation",
            snippet: "db.execute(`SELECT * FROM orders WHERE id=${id}`)",
            filename: "example.ts",
            policyName: "SQL Injection Guard",
            policySeverity: "CRITICAL",
          }),
        }),
      );
      expect(screen.getByText("Confidence: HIGH")).toBeInTheDocument();
      expect(screen.getByText("CWE-89")).toBeInTheDocument();
      expect(screen.getByText("Raw SQL query built from request input")).toBeInTheDocument();
      expect(
        screen.getByText("User-supplied parameter flows directly into execute()"),
      ).toBeInTheDocument();
      expect(screen.getByText("Direct sink reachability")).toBeInTheDocument();
      expect(
        screen.getByText("Use prepared statements with bound parameters."),
      ).toBeInTheDocument();
    });
  });
});
