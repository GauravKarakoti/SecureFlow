import crypto from "node:crypto";
import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  encodeSlackActionContext,
  resetSlackReplayCacheForTest,
  SLACK_INTERACTION_ACTION_IDS,
} from "@/lib/integrations/slack-actions";

const {
  mockRepoFindUnique,
  mockUserFindFirst,
  mockOrgMemberFindFirst,
  mockScanResultFindFirst,
  mockFindingTriageUpsert,
  mockAuditLogCreate,
  mockDispatchOutboundWebhook,
} = vi.hoisted(() => ({
  mockRepoFindUnique: vi.fn(),
  mockUserFindFirst: vi.fn(),
  mockOrgMemberFindFirst: vi.fn(),
  mockScanResultFindFirst: vi.fn(),
  mockFindingTriageUpsert: vi.fn(),
  mockAuditLogCreate: vi.fn(),
  mockDispatchOutboundWebhook: vi.fn(async () => ({ status: 200 })),
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    repository: { findUnique: mockRepoFindUnique },
    user: { findFirst: mockUserFindFirst },
    organizationMember: { findFirst: mockOrgMemberFindFirst },
    scanResult: { findFirst: mockScanResultFindFirst },
    finding: { findFirst: vi.fn(), update: vi.fn() },
    findingTriage: { upsert: mockFindingTriageUpsert },
    pullRequest: { findUnique: vi.fn() },
    auditLog: { create: mockAuditLogCreate },
  },
}));

vi.mock("@/lib/queue/outbound-dispatch", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/queue/outbound-dispatch")>();
  return {
    ...actual,
    dispatchOutboundWebhook: mockDispatchOutboundWebhook,
  };
});

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: (fn: unknown) => fn,
}));

const { mockAuth } = vi.hoisted(() => ({
  mockAuth: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: mockAuth,
}));

import { GET, POST } from "./route";

const TEST_SECRET = "slack-route-signing-secret-12345";

function buildSignedRequest(
  payloadObj: Record<string, unknown>,
  timestampSec: number,
  sigOverride?: string,
) {
  const body = `payload=${encodeURIComponent(JSON.stringify(payloadObj))}`;
  const sig =
    sigOverride ??
    `v0=${crypto
      .createHmac("sha256", TEST_SECRET)
      .update(`v0:${timestampSec}:${body}`, "utf8")
      .digest("hex")}`;

  return new NextRequest("http://localhost:9002/api/integrations/slack/actions", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      "x-slack-signature": sig,
      "x-slack-request-timestamp": String(timestampSec),
    },
    body,
  });
}

describe("POST /api/integrations/slack/actions (#3272)", () => {
  const basePayload = {
    type: "block_actions",
    user: { id: "U_TRIAGER", username: "alice", email: "alice@example.com" },
    team: { id: "T_1" },
    response_url: "https://hooks.slack.com/actions/T1/B1/resp",
    message: { text: "Alert", blocks: [{ type: "actions", elements: [] }] },
    actions: [
      {
        action_id: SLACK_INTERACTION_ACTION_IDS.DISMISS_FALSE_POSITIVE,
        value: encodeSlackActionContext({
          repositoryId: "repo-1",
          repositoryFullName: "acme/app",
          prNumber: 9,
        }),
      },
    ],
  };

  beforeEach(() => {
    vi.clearAllMocks();
    resetSlackReplayCacheForTest();
    process.env.SLACK_SIGNING_SECRET = TEST_SECRET;

    mockRepoFindUnique.mockResolvedValue({
      id: "repo-1",
      fullName: "acme/app",
      userId: "owner-1",
    });
    mockUserFindFirst.mockResolvedValue({
      id: "user-alice",
      email: "alice@example.com",
      name: "Alice",
      role: "TRIAGER",
      roles: [{ role: { name: "TRIAGER" } }],
      organizationMembership: { organizationSlug: "acme-org", role: null },
    });
    mockOrgMemberFindFirst.mockResolvedValue({
      organizationSlug: "acme-org",
      role: "OWNER",
    });
    mockScanResultFindFirst.mockResolvedValue({
      id: "scan-9",
      findings: [{ id: "f1", fingerprint: "fp-1", isShadow: false }],
    });
    mockFindingTriageUpsert.mockResolvedValue({});
    mockAuditLogCreate.mockResolvedValue({});
  });

  it("rejects invalid Slack signatures and old timestamps with 401", async () => {
    const now = Math.floor(Date.now() / 1000);
    const badSigReq = buildSignedRequest(basePayload, now, "v0=" + "0".repeat(64));
    const badSigRes = await POST(badSigReq);
    expect(badSigRes.status).toBe(401);

    const oldReq = buildSignedRequest(basePayload, now - 600);
    const oldRes = await POST(oldReq);
    expect(oldRes.status).toBe(401);
  });

  it("rejects replayed Slack payloads within the 5-minute window", async () => {
    const now = Math.floor(Date.now() / 1000);
    const first = await POST(buildSignedRequest(basePayload, now));
    expect(first.status).toBe(200);

    const replay = await POST(buildSignedRequest(basePayload, now));
    expect(replay.status).toBe(401);
    expect(mockAuditLogCreate).toHaveBeenCalledTimes(1);
  });

  it("rejects VIEWER users with 403 and writes Vault Log denial", async () => {
    mockUserFindFirst.mockResolvedValue({
      id: "user-viewer",
      email: "viewer@example.com",
      name: "Viewer",
      role: "VIEWER",
      roles: [{ role: { name: "VIEWER" } }],
      organizationMembership: { organizationSlug: "acme-org", role: "VIEWER" },
    });
    mockOrgMemberFindFirst.mockImplementation(async ({ where }: any) => {
      if (where?.userId === "owner-1") {
        return { organizationSlug: "acme-org", role: "OWNER" };
      }
      return { organizationSlug: "acme-org", role: "VIEWER" };
    });

    const now = Math.floor(Date.now() / 1000);
    const res = await POST(buildSignedRequest(basePayload, now));
    expect(res.status).toBe(403);
    expect(mockFindingTriageUpsert).not.toHaveBeenCalled();
    expect(mockAuditLogCreate).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "SLACK_ACTION_DENIED",
          decision: "DENIED",
        }),
      }),
    );
  });

  it("exposes authenticated GET status for Slack interactive actions setup", async () => {
    mockAuth.mockResolvedValueOnce(null);
    const unauth = await GET(
      new NextRequest("http://localhost:9002/api/integrations/slack/actions"),
    );
    expect(unauth.status).toBe(401);

    mockAuth.mockResolvedValueOnce({ user: { id: "user-1" } });
    const authed = await GET(
      new NextRequest("http://localhost:9002/api/integrations/slack/actions"),
    );
    expect(authed.status).toBe(200);
    const body = await authed.json();
    expect(body).toEqual(
      expect.objectContaining({
        endpoint: "/api/integrations/slack/actions",
        interactiveActionsEnabled: true,
        supportedActions: Object.values(SLACK_INTERACTION_ACTION_IDS),
      }),
    );
  });
});
