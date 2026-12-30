import crypto from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { buildSlackAlert } from "./slack";
import { formatSlackBlockKitPayload } from "@/lib/notifications/payload-formatter";
import {
  buildSlackInteractiveButtons,
  encodeSlackActionContext,
  handleSlackInteractiveAction,
  parseSlackInteractionBody,
  parseSlackInteractionPayload,
  resetSlackReplayCacheForTest,
  SLACK_INTERACTION_ACTION_IDS,
  verifySlackRequestSignature,
} from "./slack-actions";

const SIGNING_SECRET = "test-slack-signing-secret-0123456789abcdef";

function signSlackRequest(rawBody: string, timestamp: number, secret = SIGNING_SECRET): string {
  const base = `v0:${timestamp}:${rawBody}`;
  return `v0=${crypto.createHmac("sha256", secret).update(base, "utf8").digest("hex")}`;
}

function makeHarness(opts?: {
  memberFound?: boolean;
  sameOrg?: boolean;
  orgRole?: string | null;
  userRole?: string;
  openFindings?: Array<Record<string, any>>;
}) {
  const auditLogs: Array<Record<string, any>> = [];
  const triages = new Map<string, Record<string, any>>();
  const findings = (
    opts?.openFindings ?? [
      {
        id: "finding-1",
        type: "SQL Injection",
        severity: "CRITICAL",
        fileLocation: "src/db/users.ts",
        lineStart: 12,
        lineEnd: 12,
        codeSnippet: "const token = 'sk_live_' + '9xK4mQ2pR7vN8wZ3jL5tB6yC1hD0fG2';",
        explanation: "Unsanitized query string",
        remediation: "Use parameterized statements",
        fingerprint: "fp-slack-1",
        issueUrl: null,
        isShadow: false,
      },
    ]
  ).map((f) => ({ ...f }));

  const memberFound = opts?.memberFound ?? true;
  const sameOrg = opts?.sameOrg ?? true;
  const userRole = opts?.userRole ?? "TRIAGER";

  const db = {
    repository: {
      findUnique: vi.fn(async () => ({
        id: "repo-1",
        fullName: "acme/app",
        userId: "owner-1",
      })),
    },
    pullRequest: {
      findUnique: vi.fn(),
    },
    user: {
      findUnique: vi.fn(async () =>
        memberFound
          ? {
              id: "user-mapped-1",
              email: "alice@example.com",
              name: "Alice Reviewer",
              role: userRole,
              roles: [{ role: { name: userRole } }],
              organizationMembership: {
                organizationSlug: sameOrg ? "acme-org" : "other-org",
                role: opts?.orgRole ?? null,
              },
            }
          : null,
      ),
      findFirst: vi.fn(async () =>
        memberFound
          ? {
              id: "user-mapped-1",
              email: "alice@example.com",
              name: "Alice Reviewer",
              role: userRole,
              roles: [{ role: { name: userRole } }],
              organizationMembership: {
                organizationSlug: sameOrg ? "acme-org" : "other-org",
                role: opts?.orgRole ?? null,
              },
            }
          : null,
      ),
    },
    organizationMember: {
      findFirst: vi.fn(async ({ where }: any) => {
        if (where?.userId === "owner-1") {
          return { organizationSlug: "acme-org", role: "OWNER" };
        }
        if (where?.userId === "user-mapped-1" && where?.organizationSlug === "acme-org") {
          return sameOrg ? { organizationSlug: "acme-org", role: opts?.orgRole ?? "MEMBER" } : null;
        }
        return null;
      }),
    },
    scanResult: {
      findFirst: vi.fn(async () => ({ id: "scan-1", findings })),
    },
    finding: {
      findFirst: vi.fn(async () => findings[0] ?? null),
      update: vi.fn(async ({ where, data }: any) => {
        const f = findings.find((item) => item.id === where.id);
        if (f) Object.assign(f, data);
        return f;
      }),
    },
    findingTriage: {
      upsert: vi.fn(async ({ where, create, update }: any) => {
        const fp = where.repositoryId_fingerprint.fingerprint;
        const val = triages.has(fp) ? { ...triages.get(fp), ...update } : { ...create };
        triages.set(fp, val);
        return val;
      }),
    },
    auditLog: {
      create: vi.fn(async ({ data }: any) => {
        auditLogs.push(data);
        return { id: `audit-${auditLogs.length}`, ...data };
      }),
    },
  };

  return { db, auditLogs, triages, findings };
}

function makeInteractionPayload(
  actionId: string,
  overrides?: { userEmail?: string; userId?: string; responseUrl?: string },
) {
  const value = encodeSlackActionContext({
    repositoryId: "repo-1",
    repositoryFullName: "acme/app",
    prNumber: 42,
    scanResultId: "scan-1",
  });
  return {
    type: "block_actions",
    user: {
      id: overrides?.userId ?? "U_ALICE_1",
      username: "alice",
      name: "Alice Reviewer",
      ...(overrides?.userEmail ? { email: overrides.userEmail } : {}),
    },
    team: { id: "T_ACME_1" },
    response_url: overrides?.responseUrl ?? "https://hooks.slack.com/actions/T1/B1/resp1",
    message: {
      text: "SecureFlow Alert",
      blocks: [
        { type: "section", text: { type: "mrkdwn", text: "1 finding" } },
        {
          type: "actions",
          elements: [
            {
              type: "button",
              text: { type: "plain_text", text: "View Pull Request" },
              url: "https://github.com/acme/app/pull/42",
            },
            ...buildSlackInteractiveButtons({ repositoryFullName: "acme/app", prNumber: 42 }),
          ],
        },
      ],
    },
    actions: [{ action_id: actionId, value }],
  };
}

describe("Slack interactive alerts & triage actions (#3272)", () => {
  beforeEach(() => {
    resetSlackReplayCacheForTest();
  });

  it("embeds interactive triage buttons into buildSlackAlert and formatSlackBlockKitPayload", () => {
    const alert = buildSlackAlert({
      repositoryFullName: "acme/app",
      prNumber: 42,
      repositoryId: "repo-1",
      findings: [{ type: "XSS", severity: "HIGH", fileLocation: "src/app.tsx" }],
    });
    expect(alert).not.toBeNull();
    const actionsBlock = alert!.blocks.find((b: any) => b.type === "actions") as {
      elements: Array<{ action_id?: string; url?: string }>;
    };
    const actionIds = actionsBlock.elements.map((e) => e.action_id).filter(Boolean);
    expect(actionIds).toEqual([
      SLACK_INTERACTION_ACTION_IDS.DISMISS_FALSE_POSITIVE,
      SLACK_INTERACTION_ACTION_IDS.ASSIGN_TO_ME,
      SLACK_INTERACTION_ACTION_IDS.CREATE_ISSUE,
    ]);

    const channelPayload = formatSlackBlockKitPayload({
      repositoryFullName: "acme/app",
      prNumber: 42,
      findings: [{ type: "XSS", severity: "HIGH", fileLocation: "src/app.tsx" }],
    });
    const channelActions = channelPayload!.blocks.find((b) => b.type === "actions");
    expect(JSON.stringify(channelActions)).toContain(
      SLACK_INTERACTION_ACTION_IDS.DISMISS_FALSE_POSITIVE,
    );
  });

  it("verifies Slack HMAC-SHA256 signatures, enforces timestamp window, and blocks replays", async () => {
    const now = 1_770_000_000;
    const rawBody = "payload=%7B%22type%22%3A%22block_actions%22%7D";
    const validSig = signSlackRequest(rawBody, now);

    const ok = await verifySlackRequestSignature({
      rawBody,
      signatureHeader: validSig,
      timestampHeader: String(now),
      signingSecret: SIGNING_SECRET,
      nowSeconds: now + 10,
    });
    expect(ok).toMatchObject({ valid: true });

    // Replaying exact signed payload within window fails cleanly
    const replay = await verifySlackRequestSignature({
      rawBody,
      signatureHeader: validSig,
      timestampHeader: String(now),
      signingSecret: SIGNING_SECRET,
      nowSeconds: now + 15,
    });
    expect(replay).toMatchObject({
      valid: false,
      reasonCode: "replay_detected",
      statusCode: 401,
    });

    // Invalid signature rejected
    const badSig = await verifySlackRequestSignature({
      rawBody,
      signatureHeader: "v0=" + "a".repeat(64),
      timestampHeader: String(now),
      signingSecret: SIGNING_SECRET,
      nowSeconds: now,
    });
    expect(badSig).toMatchObject({
      valid: false,
      reasonCode: "invalid_signature",
      statusCode: 401,
    });

    // Timestamp older than 5 minutes (300s) rejected
    const expired = await verifySlackRequestSignature({
      rawBody,
      signatureHeader: signSlackRequest(rawBody, now - 301),
      timestampHeader: String(now - 301),
      signingSecret: SIGNING_SECRET,
      nowSeconds: now,
    });
    expect(expired).toMatchObject({
      valid: false,
      reasonCode: "timestamp_expired",
      statusCode: 401,
    });
  });

  it("rejects unmapped Slack users, non-members, and RBAC VIEWER users with Vault Log entries", async () => {
    const parsedDismiss = parseSlackInteractionPayload(
      makeInteractionPayload(SLACK_INTERACTION_ACTION_IDS.DISMISS_FALSE_POSITIVE, {
        userEmail: "unknown@external.example",
      }),
    )!;

    // Unmapped user
    const unmapped = makeHarness({ memberFound: false });
    const resUnmapped = await handleSlackInteractiveAction({
      parsed: parsedDismiss,
      db: unmapped.db as any,
    });
    expect(resUnmapped.statusCode).toBe(403);
    expect(unmapped.auditLogs[0]).toMatchObject({
      action: "SLACK_ACTION_DENIED",
      decision: "DENIED",
    });

    // Mapped user from different organization (not an installation member)
    const crossOrg = makeHarness({ memberFound: true, sameOrg: false });
    const resCrossOrg = await handleSlackInteractiveAction({
      parsed: parsedDismiss,
      db: crossOrg.db as any,
    });
    expect(resCrossOrg.statusCode).toBe(403);
    expect(crossOrg.triages.size).toBe(0);
    expect(crossOrg.auditLogs[0]?.action).toBe("SLACK_ACTION_DENIED");

    // Mapped member with VIEWER RBAC role denied
    const viewer = makeHarness({ memberFound: true, sameOrg: true, userRole: "VIEWER" });
    const resViewer = await handleSlackInteractiveAction({
      parsed: parsedDismiss,
      db: viewer.db as any,
    });
    expect(resViewer.statusCode).toBe(403);
    expect(viewer.triages.size).toBe(0);
    expect(viewer.auditLogs[0]).toMatchObject({
      action: "SLACK_ACTION_DENIED",
      decision: "DENIED",
    });
  });

  it("executes dismiss, self-assign, and issue creation for authorized members, logs to Vault Logs, and updates the Slack message", async () => {
    const responseUpdates: Array<{ url: string; payload: Record<string, unknown> }> = [];
    const sendResponseUrlFn = async (url: string, payload: Record<string, unknown>) => {
      responseUpdates.push({ url, payload });
    };

    // 1. Dismiss as False Positive (TRIAGER)
    const dismissHarness = makeHarness({ userRole: "TRIAGER" });
    const parsedDismiss = parseSlackInteractionPayload(
      makeInteractionPayload(SLACK_INTERACTION_ACTION_IDS.DISMISS_FALSE_POSITIVE),
    )!;
    const dismissRes = await handleSlackInteractiveAction({
      parsed: parsedDismiss,
      db: dismissHarness.db as any,
      mappingDeps: { slackUserMap: { U_ALICE_1: "alice@example.com" } },
      sendResponseUrlFn,
    });
    expect(dismissRes.statusCode).toBe(200);
    expect(dismissHarness.triages.get("fp-slack-1")?.status).toBe("FALSE_POSITIVE");
    expect(dismissHarness.auditLogs[0]).toMatchObject({
      userId: "user-mapped-1",
      action: "SLACK_ACTION_DISMISS_FALSE_POSITIVE",
      decision: "DISMISSED",
    });
    expect(responseUpdates).toHaveLength(1);
    expect(JSON.stringify(responseUpdates[0]?.payload)).toContain("Dismissed *1* finding(s)");

    // 2. Assign to Me (TRIAGER)
    const assignHarness = makeHarness({ userRole: "TRIAGER" });
    const parsedAssign = parseSlackInteractionPayload(
      makeInteractionPayload(SLACK_INTERACTION_ACTION_IDS.ASSIGN_TO_ME),
    )!;
    const assignRes = await handleSlackInteractiveAction({
      parsed: parsedAssign,
      db: assignHarness.db as any,
      mappingDeps: { slackUserMap: { U_ALICE_1: "user-mapped-1" } },
      sendResponseUrlFn,
    });
    expect(assignRes.statusCode).toBe(200);
    expect(assignHarness.triages.get("fp-slack-1")?.assigneeId).toBe("user-mapped-1");
    expect(assignHarness.auditLogs[0]?.action).toBe("SLACK_ACTION_ASSIGN_SELF");

    // 3. Create Issue (ADMIN)
    const issueHarness = makeHarness({ userRole: "ADMIN" });
    const mockOctokit = {
      rest: {
        issues: {
          create: vi.fn(async () => ({
            data: { html_url: "https://github.com/acme/app/issues/88", number: 88 },
          })),
        },
      },
    };
    const parsedIssue = parseSlackInteractionPayload(
      makeInteractionPayload(SLACK_INTERACTION_ACTION_IDS.CREATE_ISSUE),
    )!;
    const issueRes = await handleSlackInteractiveAction({
      parsed: parsedIssue,
      db: issueHarness.db as any,
      mappingDeps: { slackUserMap: { U_ALICE_1: "alice@example.com" } },
      githubOptions: { octokitClient: mockOctokit },
      sendResponseUrlFn,
    });
    expect(issueRes.statusCode).toBe(200);
    expect(issueRes.issueNumber).toBe(88);
    expect(issueHarness.findings[0]?.issueUrl).toBe("https://github.com/acme/app/issues/88");
    expect(issueHarness.auditLogs[0]).toMatchObject({
      action: "SLACK_ACTION_CREATE_ISSUE",
      decision: "CREATED",
    });

    // Verify form-urlencoded parser works identically
    const formEncoded = `payload=${encodeURIComponent(
      JSON.stringify(makeInteractionPayload(SLACK_INTERACTION_ACTION_IDS.DISMISS_FALSE_POSITIVE)),
    )}`;
    const parsedForm = parseSlackInteractionPayload(
      parseSlackInteractionBody(formEncoded, "application/x-www-form-urlencoded"),
    );
    expect(parsedForm?.actionId).toBe(SLACK_INTERACTION_ACTION_IDS.DISMISS_FALSE_POSITIVE);
  });
});
