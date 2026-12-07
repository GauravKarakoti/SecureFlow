import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  exportUserPrivacyArchive,
  deleteMyAccount,
  AccountDeletionConfirmationError,
} from "./account-privacy";
import { isUserSessionRevoked, _clearRevokedUsersForTest } from "./session-revocation";

function buildStatefulMockDb() {
  const state = {
    users: [
      {
        id: "user-a",
        name: "Alice User",
        githubLogin: "alice-dev",
        codename: "Tokyo",
        email: "alice@example.com",
        emailVerified: null,
        image: "https://avatars.example/alice.png",
        voiceAlertsEnabled: false,
        weeklyDigestEnabled: true,
        notifyOnAssignment: true,
        notifyOnMention: true,
        notifyOnDismissalExpiry: true,
        slackWebhookUrl: "https://hooks.slack.com/services/SECRET_ALICE_SLACK",
        chatWebhookUrl: "https://discord.com/api/webhooks/SECRET_ALICE_CHAT",
        teamsWebhookUrl: "https://outlook.office.com/webhook/SECRET_ALICE_TEAMS",
        createdAt: new Date("2026-10-01T00:00:00.000Z"),
        updatedAt: new Date("2026-12-01T00:00:00.000Z"),
      },
      {
        id: "user-b",
        name: "Bob Other",
        githubLogin: "bob-other",
        codename: "Berlin",
        email: "bob@example.com",
        emailVerified: null,
        image: null,
        voiceAlertsEnabled: true,
        weeklyDigestEnabled: false,
        notifyOnAssignment: true,
        notifyOnMention: false,
        notifyOnDismissalExpiry: true,
        slackWebhookUrl: "https://hooks.slack.com/services/SECRET_BOB_SLACK",
        chatWebhookUrl: null,
        teamsWebhookUrl: null,
        createdAt: new Date("2026-10-02T00:00:00.000Z"),
        updatedAt: new Date("2026-12-01T00:00:00.000Z"),
      },
    ],
    accounts: [
      {
        userId: "user-a",
        type: "oauth",
        provider: "github",
        providerAccountId: "gh-101",
        access_token: "gho_SUPER_SECRET_ACCESS_TOKEN_ALICE",
        refresh_token: "ghr_SUPER_SECRET_REFRESH_TOKEN_ALICE",
        id_token: "id_tok_ALICE_SECRET",
        scope: "read:user",
        createdAt: new Date("2026-10-01T00:00:00.000Z"),
      },
      {
        userId: "user-b",
        type: "oauth",
        provider: "github",
        providerAccountId: "gh-202",
        access_token: "gho_SECRET_BOB",
        refresh_token: null,
        id_token: null,
        scope: "read:user",
        createdAt: new Date("2026-10-02T00:00:00.000Z"),
      },
    ],
    sessions: [
      { sessionToken: "sess-a-1", userId: "user-a", expires: new Date("2027-01-01T00:00:00.000Z") },
      { sessionToken: "sess-b-1", userId: "user-b", expires: new Date("2027-01-01T00:00:00.000Z") },
    ],
    userRoles: [
      { id: "ur-a", userId: "user-a", role: { name: "USER" } },
      { id: "ur-b", userId: "user-b", role: { name: "ADMIN" } },
    ],
    repositories: [
      {
        id: "repo-a",
        githubId: BigInt(1001),
        fullName: "alice-dev/app",
        owner: "alice-dev",
        userId: "user-a",
        isActive: true,
        publicBadgeEnabled: false,
        codeScanningEnabled: false,
        baselineScanEnabled: true,
        baselineFrequency: "weekly",
        baselineFileLimit: 50,
        enabledPresets: ["nextjs"],
        skipDrafts: true,
        skipLabelEnabled: true,
        skipLabel: "skip-secureflow",
        createdAt: new Date("2026-10-05T00:00:00.000Z"),
      },
      {
        id: "repo-b",
        githubId: BigInt(2002),
        fullName: "bob-other/secret-repo",
        owner: "bob-other",
        userId: "user-b",
        isActive: true,
        publicBadgeEnabled: false,
        codeScanningEnabled: false,
        baselineScanEnabled: false,
        baselineFrequency: "weekly",
        baselineFileLimit: 50,
        enabledPresets: [],
        skipDrafts: null,
        skipLabelEnabled: true,
        skipLabel: "skip-secureflow",
        createdAt: new Date("2026-10-06T00:00:00.000Z"),
      },
    ],
    pullRequests: [
      {
        id: "pr-a",
        githubId: BigInt(3001),
        repositoryId: "repo-a",
        prNumber: 7,
        title: "Add login handler",
        state: "OPEN",
        status: "BLOCKED",
        authorLogin: "alice-dev",
        createdAt: new Date("2026-11-01T00:00:00.000Z"),
      },
      {
        id: "pr-b",
        githubId: BigInt(3002),
        repositoryId: "repo-b",
        prNumber: 9,
        title: "Bob PR",
        state: "OPEN",
        status: "PASS",
        authorLogin: "bob-other",
        createdAt: new Date("2026-11-02T00:00:00.000Z"),
      },
    ],
    scanResults: [
      {
        id: "scan-a",
        pullRequestId: "pr-a",
        headSha: "abc123",
        riskScore: 80,
        policyDecision: "BLOCK",
        scanType: "PR",
        createdAt: new Date("2026-11-01T00:05:00.000Z"),
      },
      {
        id: "scan-b",
        pullRequestId: "pr-b",
        headSha: "def456",
        riskScore: 0,
        policyDecision: "PASS",
        scanType: "PR",
        createdAt: new Date("2026-11-02T00:05:00.000Z"),
      },
    ],
    findings: [
      {
        id: "find-a",
        scanResultId: "scan-a",
        type: "SECRET",
        severity: "CRITICAL",
        fileLocation: "src/config.ts",
        lineStart: 10,
        lineEnd: 10,
        codeSnippet: "const rawSecret = 'unprefixed-live-password-987654'",
        explanation: "enc:v1:aes-256-gcm:encrypted-explanation",
        remediation: "Use environment variable",
        fingerprint: "fp-a1",
        cwe: "CWE-798",
        complianceTags: ["SOC 2"],
        isBaseline: false,
        suppressionStatus: null,
        createdAt: new Date("2026-11-01T00:05:00.000Z"),
      },
      {
        id: "find-b",
        scanResultId: "scan-b",
        type: "VULNERABILITY",
        severity: "HIGH",
        fileLocation: "bob/file.ts",
        lineStart: 1,
        lineEnd: 2,
        codeSnippet: "eval(bob)",
        explanation: "Bob explanation",
        remediation: null,
        fingerprint: "fp-b1",
        cwe: null,
        complianceTags: [],
        isBaseline: false,
        suppressionStatus: null,
        createdAt: new Date("2026-11-02T00:05:00.000Z"),
      },
    ],
    userPolicyToggles: [
      {
        id: "pt-a",
        userId: "user-a",
        policyTemplateId: "tpl-1",
        isActive: true,
        template: { name: "Block Secrets" },
        createdAt: new Date("2026-10-10T00:00:00.000Z"),
        updatedAt: new Date("2026-10-10T00:00:00.000Z"),
      },
      {
        id: "pt-b",
        userId: "user-b",
        policyTemplateId: "tpl-1",
        isActive: false,
        template: { name: "Block Secrets" },
        createdAt: new Date("2026-10-10T00:00:00.000Z"),
        updatedAt: new Date("2026-10-10T00:00:00.000Z"),
      },
    ],
    policyVersions: [
      {
        id: "pv-a",
        policyTemplateId: "tpl-1",
        userId: "user-a",
        versionNumber: 1,
        name: "Alice Custom Policy",
        description: "desc",
        severity: "HIGH",
        action: "BLOCK",
        rules: {},
        helpUrl: null,
        guidance: null,
        createdAt: new Date("2026-10-12T00:00:00.000Z"),
      },
    ],
    auditLogs: [
      {
        id: "aud-a",
        userId: "user-a",
        action: "POLICY_EDIT",
        resource: "policy:tpl-1",
        decision: "ALLOWED",
        metadata: { apiToken: "secret_inside_meta", detail: "changed threshold" },
        timestamp: new Date("2026-11-10T00:00:00.000Z"),
      },
      {
        id: "aud-b",
        userId: "user-b",
        action: "POLICY_EDIT",
        resource: "policy:tpl-2",
        decision: "ALLOWED",
        metadata: { detail: "bob edit" },
        timestamp: new Date("2026-11-11T00:00:00.000Z"),
      },
    ],
    apiTokens: [
      {
        id: "tok-a",
        userId: "user-a",
        name: "CLI Token",
        tokenHash: "sha256_SUPER_SECRET_HASH_DO_NOT_EXPORT",
        tokenPrefix: "sf_abcd",
        scopes: ["scan:write"],
        expiresAt: null,
        revokedAt: null,
        lastUsedAt: null,
        lastUsedIp: "198.51.100.1",
        createdAt: new Date("2026-11-15T00:00:00.000Z"),
      },
      {
        id: "tok-b",
        userId: "user-b",
        name: "Bob Token",
        tokenHash: "sha256_BOB_HASH",
        tokenPrefix: "sf_wxyz",
        scopes: ["findings:read"],
        expiresAt: null,
        revokedAt: null,
        lastUsedAt: null,
        lastUsedIp: "198.51.100.2",
        createdAt: new Date("2026-11-16T00:00:00.000Z"),
      },
    ],
    outboundWebhooks: [
      {
        id: "wh-a",
        userId: "user-a",
        url: "https://hooks.example.com/events?token=secret_query_token",
        secret: "whsec_OUTBOUND_WEBHOOK_SECRET_ALICE",
        events: ["finding.critical"],
        description: "SIEM hook",
        enabled: true,
        createdAt: new Date("2026-11-20T00:00:00.000Z"),
      },
    ],
    chatAlertChannels: [
      {
        id: "cac-a",
        userId: "user-a",
        name: "SecOps Slack",
        provider: "slack",
        encryptedUrl: "enc:v1:SECRET_CHANNEL_WEBHOOK_ALICE",
        maskedUrl: "https://hooks.slack.com/services/T000/.../XXXX",
        minSeverity: "CRITICAL",
        enabled: true,
        createdAt: new Date("2026-11-20T00:00:00.000Z"),
      },
    ],
    savedViews: [
      {
        id: "sv-a",
        userId: "user-a",
        name: "Critical Only",
        filters: { severity: "CRITICAL" },
        createdAt: new Date("2026-11-20T00:00:00.000Z"),
        updatedAt: new Date("2026-11-20T00:00:00.000Z"),
      },
    ],
    findingTriages: [
      {
        id: "ft-a",
        repositoryId: "repo-a",
        fingerprint: "fp-a1",
        status: "FALSE_POSITIVE",
        dismissalReason: "FALSE_POSITIVE",
        dismissedById: "user-a",
        assigneeId: "user-a",
        resolvedById: "user-a",
        note: "test fixture",
        dismissedAt: null,
        resolvedAt: null,
        createdAt: new Date("2026-11-21T00:00:00.000Z"),
      },
      {
        id: "ft-b",
        repositoryId: "repo-b",
        fingerprint: "fp-b1",
        status: "OPEN",
        dismissalReason: null,
        dismissedById: null,
        assigneeId: "user-a",
        resolvedById: null,
        note: null,
        dismissedAt: null,
        resolvedAt: null,
        createdAt: new Date("2026-11-22T00:00:00.000Z"),
      },
    ],
    findingNotes: [
      {
        id: "fn-a",
        findingId: "find-a",
        authorId: "user-a",
        text: "Reviewed locally",
        createdAt: new Date("2026-11-21T01:00:00.000Z"),
      },
    ],
    notifications: [
      {
        id: "notif-a",
        userId: "user-a",
        type: "MENTION",
        title: "Mentioned",
        message: "You were mentioned",
        link: null,
        readAt: null,
        createdAt: new Date("2026-11-22T00:00:00.000Z"),
      },
    ],
    securityDigests: [
      {
        id: "dig-a",
        userId: "user-a",
        startDate: new Date("2026-11-01T00:00:00.000Z"),
        endDate: new Date("2026-11-07T00:00:00.000Z"),
        newFindingsCount: 2,
        dismissedFindingsCount: 1,
        resolvedFindingsCount: 0,
        blockedPrsCount: 1,
        sentAt: new Date("2026-11-08T00:00:00.000Z"),
        createdAt: new Date("2026-11-08T00:00:00.000Z"),
      },
    ],
    webhookEvents: [
      { id: "we-a", deliveryId: "del-a", repositoryId: "repo-a" },
      { id: "we-b", deliveryId: "del-b", repositoryId: "repo-b" },
    ],
    webhookDeliveries: [
      { id: "wd-a", deliveryId: "del-a", repository: "alice-dev/app" },
      { id: "wd-b", deliveryId: "del-b", repository: "bob-other/secret-repo" },
    ],
    suppressionRules: [
      {
        id: "sr-a",
        createdById: "user-a",
        name: "Allow mock fixtures",
        ruleType: "PATH",
        pattern: "tests/**",
        reason: "Test data only",
        enabled: true,
        expiresAt: null,
        createdAt: new Date("2026-11-21T00:00:00.000Z"),
      },
    ],
    installationSettings: [{ id: "is-1", updatedBy: "user-a" }],
    idempotencyKeys: [{ id: "ik-a", userId: "user-a" }],
  };

  const db: any = {
    user: {
      findUnique: vi.fn(async ({ where }: any) => {
        const u = state.users.find((x) => x.id === where.id);
        if (!u) return null;
        return {
          ...u,
          roles: state.userRoles.filter((r) => r.userId === u.id),
          accounts: state.accounts.filter((a) => a.userId === u.id),
          repositories: state.repositories.filter((r) => r.userId === u.id),
        };
      }),
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.users.length;
        state.users = state.users.filter((u) => u.id !== where.id);
        return { count: before - state.users.length };
      }),
    },
    account: {
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.accounts.length;
        state.accounts = state.accounts.filter((x) => x.userId !== where.userId);
        return { count: before - state.accounts.length };
      }),
    },
    session: {
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.sessions.length;
        state.sessions = state.sessions.filter((x) => x.userId !== where.userId);
        return { count: before - state.sessions.length };
      }),
    },
    userRole: {
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.userRoles.length;
        state.userRoles = state.userRoles.filter((x) => x.userId !== where.userId);
        return { count: before - state.userRoles.length };
      }),
    },
    repository: {
      findMany: vi.fn(async ({ where }: any) =>
        state.repositories.filter((r) => r.userId === where.userId),
      ),
      deleteMany: vi.fn(async ({ where }: any) => {
        const removedRepoIds = new Set(
          state.repositories.filter((r) => r.userId === where.userId).map((r) => r.id),
        );
        state.repositories = state.repositories.filter((r) => r.userId !== where.userId);
        const removedPrIds = new Set(
          state.pullRequests.filter((p) => removedRepoIds.has(p.repositoryId)).map((p) => p.id),
        );
        state.pullRequests = state.pullRequests.filter((p) => !removedRepoIds.has(p.repositoryId));
        const removedScanIds = new Set(
          state.scanResults.filter((s) => removedPrIds.has(s.pullRequestId)).map((s) => s.id),
        );
        state.scanResults = state.scanResults.filter((s) => !removedPrIds.has(s.pullRequestId));
        state.findings = state.findings.filter((f) => !removedScanIds.has(f.scanResultId));
        state.findingTriages = state.findingTriages.filter(
          (ft) => !removedRepoIds.has(ft.repositoryId),
        );
        return { count: removedRepoIds.size };
      }),
    },
    pullRequest: {
      findMany: vi.fn(async ({ where }: any) => {
        const userRepos = new Set(
          state.repositories.filter((r) => r.userId === where.repository.userId).map((r) => r.id),
        );
        return state.pullRequests.filter((p) => userRepos.has(p.repositoryId));
      }),
    },
    scanResult: {
      findMany: vi.fn(async ({ where }: any) => {
        const userRepos = new Set(
          state.repositories
            .filter((r) => r.userId === where.pullRequest.repository.userId)
            .map((r) => r.id),
        );
        const userPrs = new Set(
          state.pullRequests.filter((p) => userRepos.has(p.repositoryId)).map((p) => p.id),
        );
        return state.scanResults.filter((s) => userPrs.has(s.pullRequestId));
      }),
    },
    finding: {
      findMany: vi.fn(async ({ where }: any) => {
        const userRepos = new Set(
          state.repositories
            .filter((r) => r.userId === where.scanResult.pullRequest.repository.userId)
            .map((r) => r.id),
        );
        const userPrs = new Set(
          state.pullRequests.filter((p) => userRepos.has(p.repositoryId)).map((p) => p.id),
        );
        const userScans = new Set(
          state.scanResults.filter((s) => userPrs.has(s.pullRequestId)).map((s) => s.id),
        );
        return state.findings.filter((f) => userScans.has(f.scanResultId));
      }),
    },
    userPolicyToggle: {
      findMany: vi.fn(async ({ where }: any) =>
        state.userPolicyToggles.filter((t) => t.userId === where.userId),
      ),
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.userPolicyToggles.length;
        state.userPolicyToggles = state.userPolicyToggles.filter((x) => x.userId !== where.userId);
        return { count: before - state.userPolicyToggles.length };
      }),
    },
    policyVersion: {
      findMany: vi.fn(async ({ where }: any) =>
        state.policyVersions.filter((v) => v.userId === where.userId),
      ),
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.policyVersions.length;
        state.policyVersions = state.policyVersions.filter((x) => x.userId !== where.userId);
        return { count: before - state.policyVersions.length };
      }),
    },
    auditLog: {
      findMany: vi.fn(async ({ where }: any) =>
        state.auditLogs.filter((a) => a.userId === where.userId),
      ),
      updateMany: vi.fn(async ({ where, data }: any) => {
        let count = 0;
        for (const a of state.auditLogs) {
          if (a.userId === where.userId) {
            a.userId = data.userId;
            count++;
          }
        }
        return { count };
      }),
      create: vi.fn(async ({ data }: any) => {
        const row = { id: `aud-${state.auditLogs.length + 1}`, timestamp: new Date(), ...data };
        state.auditLogs.push(row);
        return row;
      }),
    },
    apiToken: {
      findMany: vi.fn(async ({ where }: any) =>
        state.apiTokens.filter((t) => t.userId === where.userId),
      ),
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.apiTokens.length;
        state.apiTokens = state.apiTokens.filter((x) => x.userId !== where.userId);
        return { count: before - state.apiTokens.length };
      }),
    },
    outboundWebhook: {
      findMany: vi.fn(async ({ where }: any) =>
        state.outboundWebhooks.filter((w) => w.userId === where.userId),
      ),
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.outboundWebhooks.length;
        state.outboundWebhooks = state.outboundWebhooks.filter((x) => x.userId !== where.userId);
        return { count: before - state.outboundWebhooks.length };
      }),
    },
    savedView: {
      findMany: vi.fn(async ({ where }: any) =>
        state.savedViews.filter((s) => s.userId === where.userId),
      ),
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.savedViews.length;
        state.savedViews = state.savedViews.filter((x) => x.userId !== where.userId);
        return { count: before - state.savedViews.length };
      }),
    },
    findingTriage: {
      findMany: vi.fn(async ({ where }: any) => {
        const uid = where.OR[0].repository.userId;
        const userRepos = new Set(
          state.repositories.filter((r) => r.userId === uid).map((r) => r.id),
        );
        return state.findingTriages.filter(
          (ft) => userRepos.has(ft.repositoryId) || ft.assigneeId === uid,
        );
      }),
      updateMany: vi.fn(async ({ where, data }: any) => {
        let count = 0;
        for (const ft of state.findingTriages as any[]) {
          const [key, val] = Object.entries(where)[0];
          if (ft[key] === val) {
            Object.assign(ft, data);
            count++;
          }
        }
        return { count };
      }),
    },
    findingNote: {
      findMany: vi.fn(async ({ where }: any) =>
        state.findingNotes.filter((n) => n.authorId === where.authorId),
      ),
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.findingNotes.length;
        state.findingNotes = state.findingNotes.filter((x) => x.authorId !== where.authorId);
        return { count: before - state.findingNotes.length };
      }),
    },
    notification: {
      findMany: vi.fn(async ({ where }: any) =>
        state.notifications.filter((n) => n.userId === where.userId),
      ),
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.notifications.length;
        state.notifications = state.notifications.filter((x) => x.userId !== where.userId);
        return { count: before - state.notifications.length };
      }),
    },
    securityDigest: {
      findMany: vi.fn(async ({ where }: any) =>
        state.securityDigests.filter((d) => d.userId === where.userId),
      ),
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.securityDigests.length;
        state.securityDigests = state.securityDigests.filter((x) => x.userId !== where.userId);
        return { count: before - state.securityDigests.length };
      }),
    },
    webhookEvent: {
      deleteMany: vi.fn(async ({ where }: any) => {
        const ids = new Set(where.repositoryId.in);
        const before = state.webhookEvents.length;
        state.webhookEvents = state.webhookEvents.filter((w) => !ids.has(w.repositoryId));
        return { count: before - state.webhookEvents.length };
      }),
    },
    webhookDelivery: {
      deleteMany: vi.fn(async ({ where }: any) => {
        const names = new Set(where.repository.in);
        const before = state.webhookDeliveries.length;
        state.webhookDeliveries = state.webhookDeliveries.filter((w) => !names.has(w.repository));
        return { count: before - state.webhookDeliveries.length };
      }),
    },
    suppressionRule: {
      findMany: vi.fn(async ({ where }: any) =>
        state.suppressionRules.filter((r) => r.createdById === where.createdById),
      ),
      updateMany: vi.fn(async ({ where, data }: any) => {
        let count = 0;
        for (const r of state.suppressionRules) {
          if (r.createdById === where.createdById) {
            r.createdById = data.createdById;
            count++;
          }
        }
        return { count };
      }),
    },
    chatAlertChannel: {
      findMany: vi.fn(async ({ where }: any) =>
        state.chatAlertChannels.filter((c) => c.userId === where.userId),
      ),
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.chatAlertChannels.length;
        state.chatAlertChannels = state.chatAlertChannels.filter((c) => c.userId !== where.userId);
        return { count: before - state.chatAlertChannels.length };
      }),
    },
    installationSettings: {
      updateMany: vi.fn(async ({ where, data }: any) => {
        let count = 0;
        for (const s of state.installationSettings) {
          if (s.updatedBy === where.updatedBy) {
            s.updatedBy = data.updatedBy;
            count++;
          }
        }
        return { count };
      }),
    },
    idempotencyKey: {
      deleteMany: vi.fn(async ({ where }: any) => {
        const before = state.idempotencyKeys.length;
        state.idempotencyKeys = state.idempotencyKeys.filter((k) => k.userId !== where.userId);
        return { count: before - state.idempotencyKeys.length };
      }),
    },
    $transaction: vi.fn(async (cb: (tx: any) => Promise<any>) => cb(db)),
  };

  return { db, state };
}

describe("Account Privacy Export & Deletion (#2409)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _clearRevokedUsersForTest();
  });

  it("exports strictly the requesting user's records and strips all secrets", async () => {
    const { db } = buildStatefulMockDb();
    const archive = await exportUserPrivacyArchive("user-a", { db });

    expect(archive).not.toBeNull();
    expect(archive!.userId).toBe("user-a");
    expect(archive!.account.githubLogin).toBe("alice-dev");
    expect(archive!.account.hasSlackWebhook).toBe(true);
    expect(archive!.account.hasChatWebhook).toBe(true);
    expect(archive!.account.hasTeamsWebhook).toBe(true);
    expect(archive!.account.linkedProviders).toHaveLength(1);

    // Strictly scoped to user-a
    expect(archive!.repositories.map((r) => r.fullName)).toEqual(["alice-dev/app"]);
    expect(archive!.pullRequests.map((p) => p.id)).toEqual(["pr-a"]);
    expect(archive!.scanResults.map((s) => s.id)).toEqual(["scan-a"]);
    expect(archive!.findings.map((f) => f.id)).toEqual(["find-a"]);
    expect(archive!.policies.toggles).toHaveLength(1);
    expect(archive!.policies.versions).toHaveLength(1);
    expect(archive!.auditEntries.map((a) => a.id)).toEqual(["aud-a"]);
    expect(archive!.apiTokens.map((t) => t.id)).toEqual(["tok-a"]);
    expect(archive!.outboundWebhooks.map((w) => w.id)).toEqual(["wh-a"]);
    expect(archive!.chatAlertChannels.map((c) => c.id)).toEqual(["cac-a"]);
    expect(archive!.suppressionRules.map((s) => s.id)).toEqual(["sr-a"]);
    expect(archive!.findings[0].codeSnippet).toBe("[REDACTED_SECRET]");
    expect(archive!.findings[0].explanation).toBeNull();

    // Never leaks user-b data or any secrets
    const serialized = JSON.stringify(archive);
    expect(serialized).not.toContain("bob-other");
    expect(serialized).not.toContain("unprefixed-live-password-987654");
    expect(serialized).not.toContain("encrypted-explanation");
    expect(serialized).not.toContain("SECRET_CHANNEL_WEBHOOK_ALICE");
    expect(serialized).not.toContain("secret_query_token");
    expect(serialized).not.toContain("SECRET_ALICE_SLACK");
    expect(serialized).not.toContain("SECRET_ALICE_CHAT");
    expect(serialized).not.toContain("SECRET_ALICE_TEAMS");
    expect(serialized).not.toContain("gho_SUPER_SECRET_ACCESS_TOKEN_ALICE");
    expect(serialized).not.toContain("ghr_SUPER_SECRET_REFRESH_TOKEN_ALICE");
    expect(serialized).not.toContain("id_tok_ALICE_SECRET");
    expect(serialized).not.toContain("sha256_SUPER_SECRET_HASH_DO_NOT_EXPORT");
    expect(serialized).not.toContain("whsec_OUTBOUND_WEBHOOK_SECRET_ALICE");
    expect(serialized).not.toContain("secret_inside_meta");
  });

  it("rejects deletion when typed confirmation does not match the account name", async () => {
    const { db, state } = buildStatefulMockDb();

    await expect(
      deleteMyAccount({
        userId: "user-a",
        confirmation: "wrong-name",
        db,
      }),
    ).rejects.toBeInstanceOf(AccountDeletionConfirmationError);

    expect(state.users.some((u) => u.id === "user-a")).toBe(true);
    expect(await isUserSessionRevoked("user-a")).toBe(false);
  });

  it("deletes and anonymizes records atomically, revokes tokens, disconnects installations, and logs minimal audit entry", async () => {
    const { db, state } = buildStatefulMockDb();
    const revokeOAuthMock = vi.fn(async () => {});
    const disconnectInstMock = vi.fn(async () => {});

    const result = await deleteMyAccount({
      userId: "user-a",
      confirmation: "alice-dev",
      db,
      revokeOAuthToken: revokeOAuthMock,
      disconnectPersonalInstallation: disconnectInstMock,
    });

    expect(db.$transaction).toHaveBeenCalledTimes(1);
    expect(result.deleted).toBe(true);
    expect(result.alreadyDeleted).toBe(false);
    expect(result.repositoriesRemoved).toBe(1);
    expect(result.tokensRevoked).toBe(1);
    expect(result.auditEntriesAnonymized).toBe(1);
    expect(result.externalOAuthRevoked).toBe(true);
    expect(result.installationDisconnected).toBe(true);

    expect(revokeOAuthMock).toHaveBeenCalledWith({
      provider: "github",
      accessToken: "gho_SUPER_SECRET_ACCESS_TOKEN_ALICE",
    });
    expect(disconnectInstMock).toHaveBeenCalledWith("alice-dev");

    // No personal data remains for user-a in main tables
    expect(state.users.map((u) => u.id)).toEqual(["user-b"]);
    expect(state.accounts.map((a) => a.userId)).toEqual(["user-b"]);
    expect(state.sessions.map((s) => s.userId)).toEqual(["user-b"]);
    expect(state.apiTokens.map((t) => t.userId)).toEqual(["user-b"]);
    expect(state.repositories.map((r) => r.userId)).toEqual(["user-b"]);
    expect(state.pullRequests.map((p) => p.id)).toEqual(["pr-b"]);
    expect(state.findings.map((f) => f.id)).toEqual(["find-b"]);
    expect(state.outboundWebhooks).toHaveLength(0);
    expect(state.chatAlertChannels).toHaveLength(0);
    expect(state.savedViews).toHaveLength(0);
    expect(state.notifications).toHaveLength(0);
    expect(state.securityDigests).toHaveLength(0);
    expect(state.findingNotes).toHaveLength(0);
    expect(state.policyVersions).toHaveLength(0);
    expect(state.webhookEvents.map((w) => w.id)).toEqual(["we-b"]);
    expect(state.webhookDeliveries.map((w) => w.id)).toEqual(["wd-b"]);

    // Shared non-cascade attributions anonymized
    expect(state.findingTriages.find((ft) => ft.id === "ft-b")?.assigneeId).toBeNull();
    expect(state.suppressionRules[0].createdById).toBeNull();
    expect(state.installationSettings[0].updatedBy).toBeNull();

    // Audit log: user-a row anonymized + 1 minimal ACCOUNT_SELF_DELETE row without PII
    const anonymizedRow = state.auditLogs.find((a) => a.id === "aud-a")!;
    expect(anonymizedRow.userId).toBeNull();

    const selfDeleteEntry = state.auditLogs.find((a) => a.action === "ACCOUNT_SELF_DELETE")!;
    expect(selfDeleteEntry).toBeDefined();
    expect(selfDeleteEntry.userId).toBeNull();
    const auditSerialized = JSON.stringify(selfDeleteEntry);
    expect(auditSerialized).not.toContain("alice-dev");
    expect(auditSerialized).not.toContain("alice@example.com");
    expect(auditSerialized).not.toContain("user-a");

    // Old session invalidated immediately
    expect(await isUserSessionRevoked("user-a")).toBe(true);
    expect(await isUserSessionRevoked("user-b")).toBe(false);
  });

  it("is idempotent and safe to retry when account was already deleted", async () => {
    const { db, state } = buildStatefulMockDb();

    const first = await deleteMyAccount({
      userId: "user-a",
      confirmation: "alice-dev",
      db,
      revokeOAuthToken: vi.fn(async () => {}),
      disconnectPersonalInstallation: vi.fn(async () => {}),
    });
    expect(first.alreadyDeleted).toBe(false);

    const auditCountAfterFirst = state.auditLogs.length;

    const retry = await deleteMyAccount({
      userId: "user-a",
      confirmation: "alice-dev",
      db,
    });
    expect(retry.deleted).toBe(true);
    expect(retry.alreadyDeleted).toBe(true);
    expect(state.auditLogs.length).toBe(auditCountAfterFirst);
    expect(state.users.map((u) => u.id)).toEqual(["user-b"]);
  });
});
