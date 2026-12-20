import { beforeEach, describe, expect, it, vi } from "vitest";
import { toCsv } from "@/lib/utils/csv";

const prismaMock = vi.hoisted(() => ({
  repository: { findMany: vi.fn() },
  finding: { findMany: vi.fn() },
  findingTriage: { findMany: vi.fn() },
}));

vi.mock("@/lib/prisma", () => ({ default: prismaMock }));

import {
  SECRET_TYPE_CATALOG,
  aggregateSecretInventory,
  buildSecretInventoryCsvRows,
  classifySecretFinding,
  fetchSecretInventoryAnalytics,
  type RawSecretFindingRow,
} from "./secret-inventory";

describe("Secret Inventory & Leak Analytics (#3006)", () => {
  beforeEach(() => {
    prismaMock.repository.findMany.mockReset();
    prismaMock.finding.findMany.mockReset();
    prismaMock.findingTriage.findMany.mockReset();
  });

  it("classifies secret findings by provider and canonical secret type", () => {
    expect(
      classifySecretFinding({
        complianceTags: ["aws-access-key-id"],
        explanation: "Deterministic detection: AWS Access Key ID leaked in added line.",
      }),
    ).toMatchObject({ id: "aws-access-key-id", provider: "AWS" });

    expect(
      classifySecretFinding({
        explanation: "Deterministic detection: GitHub Token leaked in added line.",
      }),
    ).toMatchObject({ id: "github-token", provider: "GitHub" });

    expect(
      classifySecretFinding({
        tag: "SEC_WALLET_BIP39_SEED_PHRASE",
      }),
    ).toMatchObject({ id: "wallet-seed-phrase", provider: "Crypto Wallet" });

    expect(
      classifySecretFinding({
        explanation: "Hardcoded secret literal assigned to internal variable",
      }),
    ).toMatchObject({ id: "generic-secret-assignment", provider: "Generic" });
  });

  it("aggregates every secret type with counts, trends, top affected repos, and zero leaked secret values", () => {
    const fakeSecretValue = "AKIA1234567890EXAMPLE99";
    const makeRow = (id: string, overrides: Partial<RawSecretFindingRow>): RawSecretFindingRow => ({
      id,
      type: "SECRET",
      severity: "CRITICAL",
      fileLocation: "src/config.ts",
      lineStart: 12,
      fingerprint: `fp-${id}`,
      complianceTags: ["aws-access-key-id"],
      explanation: `Deterministic detection: AWS Access Key ID (${fakeSecretValue})`,
      createdAt: "2026-12-10T10:00:00.000Z",
      repositoryId: "repo-1",
      repositoryFullName: "acme/api",
      pullRequestNumber: 14,
      ...overrides,
    });

    const currentFindings: RawSecretFindingRow[] = [
      makeRow("1", { repositoryId: "repo-1", repositoryFullName: "acme/api" }),
      makeRow("2", { repositoryId: "repo-1", repositoryFullName: "acme/api" }),
      makeRow("3", { repositoryId: "repo-2", repositoryFullName: "acme/web" }),
      makeRow("4", {
        complianceTags: ["github-token"],
        explanation: "GitHub Token leaked",
        repositoryId: "repo-2",
        repositoryFullName: "acme/web",
        createdAt: "2026-12-11T10:00:00.000Z",
      }),
    ];

    const previousFindings: RawSecretFindingRow[] = [
      makeRow("p1", {
        complianceTags: ["aws-access-key-id"],
        explanation: "AWS Access Key ID",
        createdAt: "2026-11-15T10:00:00.000Z",
      }),
      makeRow("p2", {
        complianceTags: ["github-token"],
        explanation: "GitHub Token",
        createdAt: "2026-11-15T10:00:00.000Z",
      }),
      makeRow("p3", {
        complianceTags: ["github-token"],
        explanation: "GitHub Token",
        createdAt: "2026-11-15T10:00:00.000Z",
      }),
    ];

    const triageRows = [{ repositoryId: "repo-1", fingerprint: "fp-1", status: "RESOLVED" }];

    const result = aggregateSecretInventory({
      currentFindings,
      previousFindings,
      triageRows,
      repositories: [
        { id: "repo-1", fullName: "acme/api" },
        { id: "repo-2", fullName: "acme/web" },
      ],
    });

    // Every tracked secret type from catalog is represented
    expect(result.inventory.length).toBe(SECRET_TYPE_CATALOG.length);
    expect(result.summary).toMatchObject({
      totalFindings: 4,
      openFindings: 3,
      resolvedFindings: 1,
      previousTotalFindings: 3,
      delta: 1,
      trendDirection: "up",
      detectedSecretTypes: 2,
      affectedRepositories: 2,
      topProvider: "AWS",
      topSecretType: "AWS Access Key ID",
    });

    const awsRow = result.inventory.find((r) => r.secretType === "aws-access-key-id")!;
    expect(awsRow).toMatchObject({
      provider: "AWS",
      totalCount: 3,
      openCount: 2,
      resolvedCount: 1,
      previousCount: 1,
      delta: 2,
      trendPercent: 200,
      trendDirection: "up",
      repositoryCount: 2,
    });
    expect(awsRow.topRepositories).toEqual([
      { repositoryId: "repo-1", repositoryFullName: "acme/api", count: 2 },
      { repositoryId: "repo-2", repositoryFullName: "acme/web", count: 1 },
    ]);

    const githubRow = result.inventory.find((r) => r.secretType === "github-token")!;
    expect(githubRow).toMatchObject({
      totalCount: 1,
      previousCount: 2,
      delta: -1,
      trendPercent: -50,
      trendDirection: "down",
    });

    // Strict value omission: no secret value anywhere in serialized payload or CSV
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(fakeSecretValue);
    const csv = toCsv(buildSecretInventoryCsvRows(result.inventory));
    expect(csv).not.toContain(fakeSecretValue);
    expect(csv).toContain("AWS Access Key ID,AWS,3,2,1,1,2,up,200,2,acme/api (2); acme/web (1)");
  });

  it("enforces user repository ownership in fetchSecretInventoryAnalytics and omits codeSnippet", async () => {
    prismaMock.repository.findMany.mockResolvedValue([
      { id: "repo-alice", fullName: "alice/core" },
    ]);

    const unowned = await fetchSecretInventoryAnalytics("user-alice", {
      repositoryId: "repo-bob",
    });
    expect(unowned.summary.totalFindings).toBe(0);
    expect(prismaMock.finding.findMany).not.toHaveBeenCalled();

    prismaMock.finding.findMany.mockResolvedValue([]);
    prismaMock.findingTriage.findMany.mockResolvedValue([]);

    await fetchSecretInventoryAnalytics("user-alice", {
      repositoryId: "repo-alice",
      days: 30,
    });

    const firstQueryArg = prismaMock.finding.findMany.mock.calls[0]?.[0];
    expect(firstQueryArg.select).not.toHaveProperty("codeSnippet");
    expect(firstQueryArg.where.scanResult.pullRequest.repository).toEqual({
      id: "repo-alice",
      userId: "user-alice",
    });
  });
});
