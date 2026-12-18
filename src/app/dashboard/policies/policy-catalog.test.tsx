/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { PolicyCatalog, type PolicyCatalogItem } from "./policy-catalog";

const mockReplace = vi.fn();
let currentSearchParams = new URLSearchParams();

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    replace: mockReplace,
    refresh: vi.fn(),
  }),
  usePathname: () => "/dashboard/policies",
  useSearchParams: () => currentSearchParams,
}));

vi.mock("./policy-card", () => ({
  PolicyCard: ({ id, title, description }: { id: string; title: string; description: string }) => (
    <div data-testid={`policy-card-${id}`}>
      <h3>{title}</h3>
      <p>{description}</p>
    </div>
  ),
}));

const samplePolicies: PolicyCatalogItem[] = [
  {
    id: "p-secrets",
    name: "Prevent PII Logging",
    description: "Blocks logging sensitive tokens or credentials to stdout.",
    isActive: true,
    severity: "CRITICAL",
    action: "DENY",
    rules: { conditions: ["logging/pii/*"] },
    category: null,
    isBuiltIn: true,
  },
  {
    id: "p-injection",
    name: "Enforce Parameterized Queries",
    description: "Requires review for raw SQL queries to stop injection.",
    isActive: true,
    severity: "HIGH",
    action: "REVIEW REQUIRED",
    rules: { conditions: ["db/raw_query/*"] },
    category: null,
    isBuiltIn: true,
  },
  {
    id: "p-xss",
    name: "Prevent Unsafe DOM Injection (XSS)",
    description: "Blocks dangerouslySetInnerHTML and eval() with untrusted tokens.",
    isActive: false,
    severity: "CRITICAL",
    action: "DENY",
    rules: { conditions: ["xss/inner_html"] },
    category: null,
    isBuiltIn: true,
  },
  {
    id: "p-config",
    name: "Enforce Strict CORS Policies",
    description: "Flags wildcard CORS origins in production configs.",
    isActive: true,
    severity: "MEDIUM",
    action: "REVIEW REQUIRED",
    rules: { conditions: ["config/cors/wildcard_origin"] },
    category: null,
    isBuiltIn: true,
  },
];

function renderCatalog(policies: readonly PolicyCatalogItem[] = samplePolicies) {
  return render(
    <PolicyCatalog
      policies={policies}
      canToggle={true}
      canEdit={true}
      noTemplatesMessage="No rule templates available."
      toggleAction={vi.fn()}
      deleteAction={vi.fn()}
      overrideSeverityAction={vi.fn()}
      resetSeverityAction={vi.fn()}
    />,
  );
}

describe("PolicyCatalog search and category filters (#2719)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    currentSearchParams = new URLSearchParams();
  });

  it("searches policy names and descriptions case-insensitively and updates the URL", () => {
    renderCatalog();

    expect(screen.getByTestId("policy-results-count")).toHaveTextContent("Showing 4 of 4 policies");

    const searchInput = screen.getByTestId("policy-search-input");
    fireEvent.change(searchInput, { target: { value: "TOKENS" } });

    expect(screen.getByTestId("policy-card-p-secrets")).toBeInTheDocument();
    expect(screen.getByTestId("policy-card-p-xss")).toBeInTheDocument();
    expect(screen.queryByTestId("policy-card-p-injection")).not.toBeInTheDocument();
    expect(screen.queryByTestId("policy-card-p-config")).not.toBeInTheDocument();
    expect(screen.getByTestId("policy-results-count")).toHaveTextContent("Showing 2 of 4 policies");

    expect(mockReplace).toHaveBeenCalledWith("/dashboard/policies?q=TOKENS", { scroll: false });
  });

  it("filters by category chip and combines category with search query in URL", () => {
    renderCatalog();

    fireEvent.click(screen.getByTestId("policy-category-chip-injection"));

    expect(screen.getByTestId("policy-card-p-injection")).toBeInTheDocument();
    expect(screen.getByTestId("policy-card-p-xss")).toBeInTheDocument();
    expect(screen.queryByTestId("policy-card-p-secrets")).not.toBeInTheDocument();
    expect(mockReplace).toHaveBeenLastCalledWith("/dashboard/policies?category=injection", {
      scroll: false,
    });

    fireEvent.change(screen.getByTestId("policy-search-input"), { target: { value: "sql" } });

    expect(screen.getByTestId("policy-card-p-injection")).toBeInTheDocument();
    expect(screen.queryByTestId("policy-card-p-xss")).not.toBeInTheDocument();
    expect(mockReplace).toHaveBeenLastCalledWith("/dashboard/policies?q=sql&category=injection", {
      scroll: false,
    });
  });

  it("initializes active search and category from URL searchParams", () => {
    currentSearchParams = new URLSearchParams("q=cors&category=config");
    renderCatalog();

    expect(screen.getByTestId("policy-card-p-config")).toBeInTheDocument();
    expect(screen.queryByTestId("policy-card-p-secrets")).not.toBeInTheDocument();
    expect(screen.getByTestId("policy-results-count")).toHaveTextContent("Showing 1 of 4 policies");
  });

  it("shows an empty result state and resets filters cleanly", () => {
    renderCatalog();

    fireEvent.click(screen.getByTestId("policy-category-chip-config"));
    fireEvent.change(screen.getByTestId("policy-search-input"), {
      target: { value: "nonexistent-rule-keyword" },
    });

    const emptyState = screen.getByTestId("policy-filter-empty-state");
    expect(emptyState).toBeInTheDocument();
    expect(emptyState).toHaveTextContent("No matching security policies found");
    expect(emptyState).toHaveTextContent('"nonexistent-rule-keyword"');

    fireEvent.click(screen.getByTestId("policy-empty-reset"));

    expect(screen.queryByTestId("policy-filter-empty-state")).not.toBeInTheDocument();
    expect(screen.getByTestId("policy-results-count")).toHaveTextContent("Showing 4 of 4 policies");
    expect(mockReplace).toHaveBeenLastCalledWith("/dashboard/policies", { scroll: false });
  });

  it("renders the database empty state when no templates exist", () => {
    renderCatalog([]);
    expect(screen.getByText("No rule templates available.")).toBeInTheDocument();
    expect(screen.queryByTestId("policy-search-input")).not.toBeInTheDocument();
  });
});
