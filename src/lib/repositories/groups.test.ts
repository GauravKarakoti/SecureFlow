import { beforeEach, describe, expect, it, vi } from "vitest";

const prismaMock = vi.hoisted(() => ({
  repository: { findMany: vi.fn() },
  repositoryGroup: {
    findFirst: vi.fn(),
    findMany: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    delete: vi.fn(),
  },
  repositoryGroupMember: {
    createMany: vi.fn(),
    deleteMany: vi.fn(),
  },
  finding: { findMany: vi.fn() },
  pullRequest: { findMany: vi.fn() },
  findingTriage: { findMany: vi.fn() },
  auditLog: { findFirst: vi.fn(), create: vi.fn() },
}));

vi.mock("@/lib/prisma", () => ({ default: prismaMock }));

import {
  aggregateRepositoryGroups,
  createRepositoryGroup,
  deleteRepositoryGroup,
  updateRepositoryGroup,
} from "./groups";

describe("Repository Groups Service & Aggregation (#3005)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    prismaMock.auditLog.findFirst.mockResolvedValue(null);
    prismaMock.auditLog.create.mockResolvedValue({ id: "audit-1" });
    prismaMock.findingTriage.findMany.mockResolvedValue([]);
    prismaMock.finding.findMany.mockResolvedValue([]);
    prismaMock.pullRequest.findMany.mockResolvedValue([]);
  });

  it("ensures group totals for open findings, severity, PRs, and trends match the exact sum of member repositories", () => {
    const now = new Date("2026-12-20T12:00:00.000Z");
    const repositories = [
      { id: "r1", fullName: "acme/checkout-api" },
      { id: "r2", fullName: "acme/checkout-ui" },
      { id: "r3", fullName: "acme/billing-worker" },
    ];

    const groups = [
      {
        id: "g-checkout",
        name: "Checkout Platform",
        description: "Payment & cart services",
        color: "#8b5cf6",
        createdAt: now,
        updatedAt: now,
        repositoryIds: ["r1", "r2"],
      },
      {
        id: "g-billing",
        name: "Billing",
        createdAt: now,
        updatedAt: now,
        repositoryIds: ["r3"],
      },
    ];

    const findings = [
      // r1: 2 unique current findings (1 CRITICAL, 1 HIGH), 1 suppressed, 1 previous-period
      {
        repositoryId: "r1",
        fingerprint: "fp-1",
        severity: "CRITICAL",
        createdAt: "2026-12-18T10:00:00.000Z",
      },
      {
        repositoryId: "r1",
        fingerprint: "fp-1", // duplicate across pushes -> deduplicated
        severity: "CRITICAL",
        createdAt: "2026-12-19T10:00:00.000Z",
      },
      {
        repositoryId: "r1",
        fingerprint: "fp-2",
        severity: "HIGH",
        createdAt: "2026-12-15T10:00:00.000Z",
      },
      {
        repositoryId: "r1",
        fingerprint: "fp-suppressed",
        severity: "CRITICAL",
        createdAt: "2026-12-15T10:00:00.000Z",
      },
      // r2: 1 MEDIUM finding, 1 previous period finding
      {
        repositoryId: "r2",
        fingerprint: "fp-3",
        severity: "MEDIUM",
        createdAt: "2026-12-10T10:00:00.000Z",
      },
      {
        repositoryId: "r2",
        fingerprint: "fp-prev",
        severity: "LOW",
        createdAt: "2026-11-10T10:00:00.000Z",
      },
      // r3: 1 HIGH finding in Billing
      {
        repositoryId: "r3",
        fingerprint: "fp-4",
        severity: "HIGH",
        createdAt: "2026-12-19T10:00:00.000Z",
      },
    ];

    const result = aggregateRepositoryGroups({
      groups,
      repositories,
      findings,
      pullRequests: [
        { repositoryId: "r1", status: "BLOCKED" },
        { repositoryId: "r2", status: "PASS" },
        { repositoryId: "r3", status: "PASS" },
      ],
      suppressedFingerprints: ["fp-suppressed"],
      now,
    });

    const checkout = result.find((g) => g.id === "g-checkout")!;
    expect(checkout.repositoryCount).toBe(2);

    const sumOpen = checkout.members.reduce((s, m) => s + m.openFindings, 0);
    const sumCritical = checkout.members.reduce((s, m) => s + m.severityCounts.critical, 0);
    const sumHigh = checkout.members.reduce((s, m) => s + m.severityCounts.high, 0);
    const sumMedium = checkout.members.reduce((s, m) => s + m.severityCounts.medium, 0);
    const sumLow = checkout.members.reduce((s, m) => s + m.severityCounts.low, 0);

    expect(checkout.openFindings).toBe(sumOpen);
    expect(checkout.openFindings).toBe(4);
    expect(checkout.severityCounts).toEqual({
      critical: sumCritical,
      high: sumHigh,
      medium: sumMedium,
      low: sumLow,
      info: 0,
    });
    expect(checkout.blockedPRs).toBe(1);
    expect(checkout.approvedPRs).toBe(1);
    expect(checkout.currentPeriodFindings).toBe(4);
    expect(checkout.previousPeriodFindings).toBe(1);
    expect(checkout.trendDelta).toBe(3);
    expect(checkout.trendPercent).toBe(300);
    expect(checkout.trendDirection).toBe("up");
  });

  it("creates groups, adds and removes repositories, deletes groups, and writes audit logs", async () => {
    prismaMock.repository.findMany.mockResolvedValue([
      { id: "r1", fullName: "acme/api" },
      { id: "r2", fullName: "acme/web" },
    ]);
    prismaMock.repositoryGroup.findFirst
      .mockResolvedValueOnce(null) // duplicate name check in create
      .mockResolvedValueOnce({
        id: "g1",
        name: "Platform",
        members: [{ repositoryId: "r1" }],
      }) // update lookup
      .mockResolvedValueOnce({
        id: "g1",
        name: "Platform",
        members: [{ repositoryId: "r2" }],
      }); // delete lookup
    prismaMock.repositoryGroup.create.mockResolvedValue({
      id: "g1",
      name: "Platform",
      description: null,
      color: "#6366f1",
      createdAt: new Date(),
      updatedAt: new Date(),
    });
    prismaMock.repositoryGroup.findMany.mockResolvedValue([
      {
        id: "g1",
        name: "Platform",
        description: null,
        color: "#6366f1",
        createdAt: new Date(),
        updatedAt: new Date(),
        members: [{ repositoryId: "r1" }],
      },
    ]);

    const created = await createRepositoryGroup(
      "user-1",
      { name: "Platform", repositoryIds: ["r1"] },
      "admin-1",
    );
    expect(created.name).toBe("Platform");
    expect(prismaMock.auditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          userId: "admin-1",
          action: "repository_group.created",
          resource: "repository_group:g1",
        }),
      }),
    );

    prismaMock.repositoryGroup.findMany.mockResolvedValue([
      {
        id: "g1",
        name: "Platform",
        description: null,
        color: "#6366f1",
        createdAt: new Date(),
        updatedAt: new Date(),
        members: [{ repositoryId: "r2" }],
      },
    ]);

    const updated = await updateRepositoryGroup(
      "user-1",
      "g1",
      { addRepositoryIds: ["r2"], removeRepositoryIds: ["r1"] },
      "admin-1",
    );
    expect(updated.repositoryIds).toEqual(["r2"]);
    expect(prismaMock.repositoryGroupMember.deleteMany).toHaveBeenCalledWith({
      where: { groupId: "g1", repositoryId: { in: ["r1"] } },
    });
    expect(prismaMock.repositoryGroupMember.createMany).toHaveBeenCalledWith({
      data: [{ groupId: "g1", repositoryId: "r2" }],
      skipDuplicates: true,
    });
    expect(prismaMock.auditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "repository_group.members_updated",
          metadata: expect.objectContaining({
            addedRepositoryIds: ["r2"],
            removedRepositoryIds: ["r1"],
          }),
        }),
      }),
    );

    await deleteRepositoryGroup("user-1", "g1", "admin-1");
    expect(prismaMock.repositoryGroup.delete).toHaveBeenCalledWith({ where: { id: "g1" } });
    expect(prismaMock.auditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "repository_group.deleted",
          resource: "repository_group:g1",
        }),
      }),
    );
  });
});
