import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { hashCalendarFeedToken } from "@/lib/findings/calendar-feed-token";

const mocks = vi.hoisted(() => ({
  auth: vi.fn(),
  userFindUnique: vi.fn(),
  userFindMany: vi.fn(),
  userUpdate: vi.fn(),
  findingFindMany: vi.fn(),
  getUserTriage: vi.fn(),
  writeChainedAuditLog: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: mocks.auth,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    user: {
      findUnique: mocks.userFindUnique,
      findMany: mocks.userFindMany,
      update: mocks.userUpdate,
    },
    finding: {
      findMany: mocks.findingFindMany,
    },
  },
}));

vi.mock("@/lib/triage/queries", () => ({
  getUserTriage: mocks.getUserTriage,
  triageKey: (repoId: string, fp: string) => `${repoId}:${fp}`,
}));

vi.mock("@/lib/audit/audit-chain", () => ({
  writeChainedAuditLog: mocks.writeChainedAuditLog,
}));

import { GET as getCalendarIcs } from "./route";
import {
  GET as getTokenStatus,
  POST as regenerateToken,
  DELETE as revokeToken,
} from "./token/route";

describe("Remediation calendar ICS & revocable token routes (#3077)", () => {
  const sampleRows = [
    {
      id: "finding-open-1",
      type: "SECRET",
      severity: "CRITICAL",
      cwe: "CWE-798",
      fileLocation: "src/config/keys.ts",
      lineStart: 4,
      codeSnippet: "const secret = 'ghp_ShouldNeverBeInCalendar1234567890';",
      fingerprint: "fp-1",
      suppressionStatus: null,
      createdAt: new Date("2026-12-01T10:00:00.000Z"),
      scanResult: {
        pullRequest: {
          prNumber: 12,
          repositoryId: "repo-1",
          repository: { id: "repo-1", fullName: "acme/core" },
        },
      },
    },
    {
      id: "finding-resolved-2",
      type: "SQL Injection",
      severity: "HIGH",
      cwe: "CWE-89",
      fileLocation: "src/db.ts",
      lineStart: 20,
      fingerprint: "fp-2",
      suppressionStatus: null,
      createdAt: new Date("2026-12-01T10:00:00.000Z"),
      scanResult: {
        pullRequest: {
          prNumber: 15,
          repositoryId: "repo-2",
          repository: { id: "repo-2", fullName: "acme/web" },
        },
      },
    },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    mocks.userUpdate.mockResolvedValue({});
    mocks.userFindMany.mockResolvedValue([]);
    mocks.writeChainedAuditLog.mockResolvedValue({});
    mocks.findingFindMany.mockResolvedValue(sampleRows);
    mocks.getUserTriage.mockResolvedValue({
      suppressedFingerprints: ["fp-2"],
      byKey: new Map([
        ["repo-1:fp-1", { status: "OPEN", assigneeId: "user-1" }],
        ["repo-2:fp-2", { status: "RESOLVED", assigneeId: "user-1" }],
      ]),
    });
  });

  it("returns 401 when unauthenticated and without a valid feed token", async () => {
    mocks.auth.mockResolvedValueOnce(null);
    const res = await getCalendarIcs(
      new NextRequest("http://localhost:9002/api/findings/calendar"),
    );
    expect(res.status).toBe(401);

    mocks.userFindUnique.mockResolvedValueOnce(null);
    const badTokenRes = await getCalendarIcs(
      new NextRequest(
        "http://localhost:9002/api/findings/calendar?token=sfcal_invalid_revoked_token_123456",
      ),
    );
    expect(badTokenRes.status).toBe(401);
  });

  it("authenticates subscribable feed URL via revocable token, omits completed findings and secrets", async () => {
    const rawToken = "sfcal_" + "a".repeat(64);
    mocks.userFindUnique.mockResolvedValueOnce({ id: "user-1" });

    const res = await getCalendarIcs(
      new NextRequest(`http://localhost:9002/api/findings/calendar?token=${rawToken}`),
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("text/calendar");
    expect(mocks.userFindUnique).toHaveBeenCalledWith({
      where: { calendarFeedTokenHash: hashCalendarFeedToken(rawToken) },
      select: { id: true },
    });

    const body = await res.text();
    const unfolded = body.replace(/\r\n /g, "");
    expect(unfolded).toContain("UID:finding-finding-open-1@secureflow.local");
    expect(unfolded).not.toContain("finding-resolved-2");
    expect(unfolded).not.toContain("ghp_ShouldNeverBeInCalendar");
  });

  it("generates, inspects, regenerates, and revokes the user calendar feed token", async () => {
    mocks.auth.mockResolvedValue({ user: { id: "user-1" } });

    const genRes = await regenerateToken(
      new NextRequest("http://localhost:9002/api/findings/calendar/token", { method: "POST" }),
    );
    expect(genRes.status).toBe(200);
    const genData = await genRes.json();
    expect(genData.ok).toBe(true);
    expect(genData.token).toMatch(/^sfcal_[a-f0-9]{64}$/);
    expect(genData.feedUrl).toContain(`/api/findings/calendar?token=${genData.token}`);
    expect(mocks.userUpdate).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { id: "user-1" },
        data: expect.objectContaining({
          calendarFeedTokenHash: hashCalendarFeedToken(genData.token),
        }),
      }),
    );

    mocks.userFindUnique.mockResolvedValueOnce({
      calendarFeedTokenHash: "stored-hash",
      calendarFeedTokenPrefix: genData.tokenPrefix,
      calendarFeedTokenCreatedAt: new Date("2026-12-20T00:00:00.000Z"),
    });
    const statusRes = await getTokenStatus();
    expect(statusRes.status).toBe(200);
    const statusData = await statusRes.json();
    expect(statusData.hasToken).toBe(true);
    expect(statusData.tokenPrefix).toBe(genData.tokenPrefix);

    const revRes = await revokeToken();
    expect(revRes.status).toBe(200);
    expect(mocks.userUpdate).toHaveBeenLastCalledWith({
      where: { id: "user-1" },
      data: {
        calendarFeedTokenHash: null,
        calendarFeedTokenPrefix: null,
        calendarFeedTokenCreatedAt: null,
      },
    });
  });
});
