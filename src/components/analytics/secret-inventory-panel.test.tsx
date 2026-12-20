/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, within } from "@testing-library/react";

const exportMocks = vi.hoisted(() => ({
  downloadCSV: vi.fn(),
}));

vi.mock("@/lib/utils/exportCsv", () => ({
  downloadCSV: exportMocks.downloadCSV,
}));

import { SecretInventoryPanel } from "./secret-inventory-panel";
import {
  aggregateSecretInventory,
  buildSecretInventoryCsvRows,
  type RawSecretFindingRow,
} from "@/lib/analytics/secret-inventory";

describe("SecretInventoryPanel (#3006)", () => {
  const samplePayload = (() => {
    const currentFindings: RawSecretFindingRow[] = [
      {
        id: "f-aws-1",
        type: "SECRET",
        severity: "CRITICAL",
        fileLocation: "src/aws.ts",
        lineStart: 10,
        fingerprint: "fp-aws-1",
        complianceTags: ["aws-access-key-id"],
        explanation: "Deterministic detection: AWS Access Key ID",
        createdAt: "2026-12-18T10:00:00.000Z",
        repositoryId: "repo-1",
        repositoryFullName: "acme/api",
        pullRequestNumber: 5,
      },
      {
        id: "f-aws-2",
        type: "SECRET",
        severity: "CRITICAL",
        fileLocation: "infra/deploy.ts",
        lineStart: 22,
        fingerprint: "fp-aws-2",
        complianceTags: ["aws-access-key-id"],
        explanation: "Deterministic detection: AWS Access Key ID",
        createdAt: "2026-12-19T10:00:00.000Z",
        repositoryId: "repo-2",
        repositoryFullName: "acme/worker",
        pullRequestNumber: 8,
      },
      {
        id: "f-gh-1",
        type: "SECRET",
        severity: "CRITICAL",
        fileLocation: "scripts/release.sh",
        lineStart: 3,
        fingerprint: "fp-gh-1",
        complianceTags: ["github-token"],
        explanation: "Deterministic detection: GitHub Token",
        createdAt: "2026-12-17T10:00:00.000Z",
        repositoryId: "repo-1",
        repositoryFullName: "acme/api",
        pullRequestNumber: 4,
      },
    ];

    return aggregateSecretInventory({
      currentFindings,
      previousFindings: [
        {
          id: "prev-1",
          type: "SECRET",
          severity: "CRITICAL",
          fileLocation: "src/aws.ts",
          fingerprint: "fp-prev-1",
          complianceTags: ["aws-access-key-id"],
          createdAt: "2026-11-15T10:00:00.000Z",
          repositoryId: "repo-1",
          repositoryFullName: "acme/api",
        },
      ],
      repositories: [
        { id: "repo-1", fullName: "acme/api" },
        { id: "repo-2", fullName: "acme/worker" },
      ],
    });
  })();

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("lists every secret type with counts, trends, and affected repos without displaying secret values", () => {
    render(<SecretInventoryPanel initialData={samplePayload} />);

    const awsRow = screen.getByTestId("secret-type-row-aws-access-key-id");
    expect(awsRow).toHaveTextContent("AWS Access Key ID");
    expect(awsRow).toHaveTextContent("AWS");
    expect(awsRow).toHaveTextContent("+1 (+100%)");
    expect(awsRow).toHaveTextContent("acme/api (1)");
    expect(awsRow).toHaveTextContent("acme/worker (1)");

    // Zero-count types are also listed
    const stripeRow = screen.getByTestId("secret-type-row-stripe-key");
    expect(stripeRow).toHaveTextContent("Stripe API Key");
    expect(stripeRow).toHaveTextContent("0 (0%)");
  });

  it("filters findings when clicking a secret type and links cleanly to /dashboard/findings", () => {
    render(<SecretInventoryPanel initialData={samplePayload} />);

    const findingsTable = screen.getByTestId("secret-findings-table");
    expect(findingsTable.querySelectorAll("tbody tr")).toHaveLength(3);

    fireEvent.click(screen.getByTestId("filter-secret-type-github-token"));

    expect(screen.getByTestId("secret-type-row-github-token")).toHaveAttribute(
      "data-selected",
      "true",
    );
    const filteredRows = within(screen.getByTestId("secret-findings-table")).getAllByRole("row");
    // 1 header row + 1 matching finding row
    expect(filteredRows).toHaveLength(2);
    expect(screen.getByTestId("secret-finding-row-f-gh-1")).toBeInTheDocument();
    expect(screen.queryByTestId("secret-finding-row-f-aws-1")).not.toBeInTheDocument();

    expect(screen.getByTestId("view-in-findings-link")).toHaveAttribute(
      "href",
      "/dashboard/findings?type=SECRET&secretType=github-token",
    );

    fireEvent.click(screen.getByTestId("clear-secret-type-filter"));
    expect(screen.getByTestId("secret-findings-table").querySelectorAll("tbody tr")).toHaveLength(
      3,
    );
  });

  it("exports CSV matching the exact on-screen inventory rows and counts", () => {
    render(<SecretInventoryPanel initialData={samplePayload} />);

    fireEvent.click(screen.getByTestId("export-secret-inventory-csv"));

    expect(exportMocks.downloadCSV).toHaveBeenCalledTimes(1);
    expect(exportMocks.downloadCSV).toHaveBeenCalledWith(
      buildSecretInventoryCsvRows(samplePayload.inventory),
      "secret-inventory-analytics.csv",
    );
  });
});
