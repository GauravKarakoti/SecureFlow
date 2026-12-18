import crypto from "node:crypto";
import prisma from "@/lib/prisma";
import { createGitHubAppClient, getGitHubApiUrl } from "@/lib/github/app-auth";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { scrubSensitiveData } from "@/lib/redaction";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { ENCRYPTION_PREFIX } from "@/lib/security/finding-encryption";
import { markUserSessionRevoked } from "./session-revocation";
import { serializeBigIntId } from "@/lib/serialization/bigint";

export const PRIVACY_EXPORT_SCHEMA_VERSION = "1.0";

export interface PrivacyExportArchive {
  schemaVersion: string;
  exportedAt: string;
  userId: string;
  account: {
    id: string;
    name: string | null;
    githubLogin: string | null;
    codename: string | null;
    email: string | null;
    emailVerified: string | null;
    image: string | null;
    voiceAlertsEnabled: boolean;
    weeklyDigestEnabled: boolean;
    notifyOnAssignment: boolean;
    notifyOnMention: boolean;
    notifyOnDismissalExpiry: boolean;
    hasSlackWebhook: boolean;
    hasChatWebhook: boolean;
    hasTeamsWebhook: boolean;
    roles: string[];
    linkedProviders: Array<{
      provider: string;
      type: string;
      scope: string | null;
      createdAt: string;
    }>;
    createdAt: string;
    updatedAt: string;
  };
  repositories: Array<{
    id: string;
    githubId: string;
    fullName: string;
    owner: string;
    isActive: boolean;
    publicBadgeEnabled: boolean;
    codeScanningEnabled: boolean;
    baselineScanEnabled: boolean;
    baselineFrequency: string;
    baselineFileLimit: number;
    enabledPresets: string[];
    skipDrafts: boolean | null;
    skipLabelEnabled: boolean;
    skipLabel: string;
    commentOnClean: boolean | null;
    createdAt: string;
  }>;
  pullRequests: Array<{
    id: string;
    githubId: string;
    repositoryId: string;
    prNumber: number;
    title: string;
    state: string;
    status: string;
    authorLogin: string | null;
    createdAt: string;
  }>;
  scanResults: Array<{
    id: string;
    pullRequestId: string;
    headSha: string | null;
    riskScore: number;
    policyDecision: string;
    scanType: string;
    createdAt: string;
  }>;
  findings: Array<{
    id: string;
    scanResultId: string;
    type: string;
    severity: string;
    fileLocation: string;
    lineStart: number | null;
    lineEnd: number | null;
    codeSnippet: string | null;
    explanation: string | null;
    remediation: string | null;
    fingerprint: string;
    cwe: string | null;
    complianceTags: string[];
    isBaseline: boolean;
    suppressionStatus: string | null;
    createdAt: string;
  }>;
  policies: {
    toggles: Array<{
      id: string;
      policyTemplateId: string;
      policyName: string | null;
      isActive: boolean;
      createdAt: string;
      updatedAt: string;
    }>;
    versions: Array<{
      id: string;
      policyTemplateId: string;
      versionNumber: number;
      name: string;
      description: string;
      severity: string;
      action: string;
      rules: unknown;
      helpUrl: string | null;
      guidance: string | null;
      createdAt: string;
    }>;
  };
  auditEntries: Array<{
    id: string;
    action: string;
    resource: string;
    decision: string | null;
    metadata: unknown;
    timestamp: string;
  }>;
  apiTokens: Array<{
    id: string;
    name: string;
    tokenPrefix: string;
    scopes: string[];
    expiresAt: string | null;
    revokedAt: string | null;
    lastUsedAt: string | null;
    createdAt: string;
  }>;
  outboundWebhooks: Array<{
    id: string;
    url: string;
    events: string[];
    description: string | null;
    enabled: boolean;
    createdAt: string;
  }>;
  savedViews: Array<{
    id: string;
    name: string;
    filters: unknown;
    createdAt: string;
    updatedAt: string;
  }>;
  findingTriages: Array<{
    id: string;
    repositoryId: string;
    fingerprint: string;
    status: string;
    dismissalReason: string | null;
    note: string | null;
    dismissedAt: string | null;
    resolvedAt: string | null;
    createdAt: string;
  }>;
  findingNotes: Array<{
    id: string;
    findingId: string;
    text: string;
    createdAt: string;
  }>;
  notifications: Array<{
    id: string;
    type: string;
    title: string;
    message: string;
    link: string | null;
    readAt: string | null;
    createdAt: string;
  }>;
  securityDigests: Array<{
    id: string;
    startDate: string;
    endDate: string;
    newFindingsCount: number;
    dismissedFindingsCount: number;
    resolvedFindingsCount: number;
    blockedPrsCount: number;
    sentAt: string | null;
    createdAt: string;
  }>;
  chatAlertChannels: Array<{
    id: string;
    name: string;
    provider: string;
    maskedUrl: string;
    minSeverity: string;
    enabled: boolean;
    createdAt: string;
  }>;
  suppressionRules: Array<{
    id: string;
    name: string;
    ruleType: string;
    pattern: string;
    reason: string | null;
    enabled: boolean;
    expiresAt: string | null;
    createdAt: string;
  }>;
}

function toIso(value: Date | string | null | undefined): string | null {
  if (!value) return null;
  if (value instanceof Date) return value.toISOString();
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toISOString();
}

const SENSITIVE_QUERY_PARAM = /(?:secret|token|password|passwd|apikey|api_key|key|auth|signature)/i;

function scrubWebhookUrlCredentials(url: string): string {
  try {
    const parsed = new URL(url);
    if (parsed.username || parsed.password) {
      parsed.username = "[REDACTED]";
      parsed.password = "";
    }
    for (const [param] of Array.from(parsed.searchParams.entries())) {
      if (SENSITIVE_QUERY_PARAM.test(param)) {
        parsed.searchParams.set(param, "[REDACTED]");
      }
    }
    return parsed.toString();
  } catch {
    return scrubSensitiveData(url);
  }
}

function sanitizeExportFindingText(
  value: unknown,
  options: { findingType?: unknown; isCodeSnippet?: boolean } = {},
): string | null {
  if (typeof value !== "string" || value.length === 0) return null;
  if (value.startsWith(ENCRYPTION_PREFIX)) return null;
  if (options.isCodeSnippet && String(options.findingType || "").toUpperCase() === "SECRET") {
    return "[REDACTED_SECRET]";
  }
  return scrubSensitiveData(maskFindingText(value));
}

function stripSecretsFromMetadata(metadata: unknown): unknown {
  if (!metadata || typeof metadata !== "object") return metadata ?? null;
  if (Array.isArray(metadata)) return metadata.map(stripSecretsFromMetadata);

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(metadata as Record<string, unknown>)) {
    const lower = k.toLowerCase();
    if (
      lower.includes("secret") ||
      lower.includes("token") ||
      lower.includes("password") ||
      lower.includes("privatekey") ||
      lower.includes("private_key") ||
      lower.includes("apikey") ||
      lower.includes("api_key") ||
      lower.includes("webhook") ||
      lower.includes("credential") ||
      lower.includes("authorization") ||
      lower.includes("cookie") ||
      lower.includes("bearer") ||
      lower.includes("encrypted")
    ) {
      out[k] = "[REDACTED]";
    } else if (typeof v === "string") {
      out[k] = scrubSensitiveData(maskFindingText(v));
    } else if (v && typeof v === "object") {
      out[k] = stripSecretsFromMetadata(v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

export function getExpectedAccountConfirmationName(user: {
  githubLogin?: string | null;
  name?: string | null;
  email?: string | null;
  codename?: string | null;
  id?: string | null;
}): string {
  const candidates = [user.githubLogin, user.name, user.email, user.codename, user.id];
  for (const candidate of candidates) {
    if (typeof candidate === "string" && candidate.trim().length > 0) {
      return candidate.trim();
    }
  }
  return "";
}

/**
 * Builds a complete, user-scoped JSON export of all SecureFlow records owned by `userId`.
 * Explicitly excludes credentials, OAuth tokens, API token hashes, and webhook secrets.
 */
export async function exportUserPrivacyArchive(
  userId: string,
  deps: { db?: typeof prisma | any } = {},
): Promise<PrivacyExportArchive | null> {
  if (!userId) return null;
  const db = deps.db ?? prisma;

  const user = await db.user?.findUnique?.({
    where: { id: userId },
    select: {
      id: true,
      name: true,
      githubLogin: true,
      codename: true,
      email: true,
      emailVerified: true,
      image: true,
      voiceAlertsEnabled: true,
      weeklyDigestEnabled: true,
      notifyOnAssignment: true,
      notifyOnMention: true,
      notifyOnDismissalExpiry: true,
      slackWebhookUrl: true,
      chatWebhookUrl: true,
      teamsWebhookUrl: true,
      createdAt: true,
      updatedAt: true,
      roles: { select: { role: { select: { name: true } } } },
      accounts: {
        select: {
          provider: true,
          type: true,
          scope: true,
          createdAt: true,
        },
      },
    },
  });

  if (!user) {
    return null;
  }

  const safeQuery = async <T>(fn: (() => Promise<T>) | undefined, fallback: T): Promise<T> => {
    if (!fn) return fallback;
    try {
      const res = await fn();
      return res ?? fallback;
    } catch {
      return fallback;
    }
  };

  const [
    repositories,
    pullRequests,
    scanResults,
    findings,
    policyToggles,
    policyVersions,
    auditEntries,
    apiTokens,
    outboundWebhooks,
    savedViews,
    findingTriages,
    findingNotes,
    notifications,
    securityDigests,
    chatAlertChannels,
    suppressionRules,
  ] = await Promise.all([
    safeQuery(
      () =>
        db.repository?.findMany?.({
          where: { userId },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.pullRequest?.findMany?.({
          where: { repository: { userId } },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.scanResult?.findMany?.({
          where: { pullRequest: { repository: { userId } } },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.finding?.findMany?.({
          where: { scanResult: { pullRequest: { repository: { userId } } } },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.userPolicyToggle?.findMany?.({
          where: { userId },
          include: { template: { select: { name: true } } },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.policyVersion?.findMany?.({
          where: { userId },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.auditLog?.findMany?.({
          where: { userId },
          orderBy: { timestamp: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.apiToken?.findMany?.({
          where: { userId },
          select: {
            id: true,
            name: true,
            tokenPrefix: true,
            scopes: true,
            expiresAt: true,
            revokedAt: true,
            lastUsedAt: true,
            createdAt: true,
          },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.outboundWebhook?.findMany?.({
          where: { userId },
          select: {
            id: true,
            url: true,
            events: true,
            description: true,
            enabled: true,
            createdAt: true,
          },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.savedView?.findMany?.({
          where: { userId },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.findingTriage?.findMany?.({
          where: { OR: [{ repository: { userId } }, { assigneeId: userId }] },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.findingNote?.findMany?.({
          where: { authorId: userId },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.notification?.findMany?.({
          where: { userId },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.securityDigest?.findMany?.({
          where: { userId },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.chatAlertChannel?.findMany?.({
          where: { userId },
          select: {
            id: true,
            name: true,
            provider: true,
            maskedUrl: true,
            minSeverity: true,
            enabled: true,
            createdAt: true,
          },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
    safeQuery(
      () =>
        db.suppressionRule?.findMany?.({
          where: { createdById: userId },
          select: {
            id: true,
            name: true,
            ruleType: true,
            pattern: true,
            reason: true,
            enabled: true,
            expiresAt: true,
            createdAt: true,
          },
          orderBy: { createdAt: "desc" },
        }),
      [],
    ),
  ]);

  return {
    schemaVersion: PRIVACY_EXPORT_SCHEMA_VERSION,
    exportedAt: new Date().toISOString(),
    userId: user.id,
    account: {
      id: user.id,
      name: user.name ?? null,
      githubLogin: user.githubLogin ?? null,
      codename: user.codename ?? null,
      email: user.email ?? null,
      emailVerified: toIso(user.emailVerified),
      image: user.image ?? null,
      voiceAlertsEnabled: Boolean(user.voiceAlertsEnabled),
      weeklyDigestEnabled: user.weeklyDigestEnabled !== false,
      notifyOnAssignment: user.notifyOnAssignment !== false,
      notifyOnMention: user.notifyOnMention !== false,
      notifyOnDismissalExpiry: user.notifyOnDismissalExpiry !== false,
      hasSlackWebhook: Boolean(user.slackWebhookUrl),
      hasChatWebhook: Boolean(user.chatWebhookUrl),
      hasTeamsWebhook: Boolean(user.teamsWebhookUrl),
      roles: Array.isArray(user.roles)
        ? user.roles.map((r: any) => r?.role?.name).filter(Boolean)
        : [],
      linkedProviders: Array.isArray(user.accounts)
        ? user.accounts.map((a: any) => ({
            provider: a.provider,
            type: a.type,
            scope: a.scope ?? null,
            createdAt: toIso(a.createdAt) || "",
          }))
        : [],
      createdAt: toIso(user.createdAt) || "",
      updatedAt: toIso(user.updatedAt) || "",
    },
    repositories: (repositories as any[]).map((r) => ({
      id: r.id,
      githubId: serializeBigIntId(r.githubId) ?? "",
      fullName: r.fullName,
      owner: r.owner,
      isActive: Boolean(r.isActive),
      publicBadgeEnabled: Boolean(r.publicBadgeEnabled),
      codeScanningEnabled: Boolean(r.codeScanningEnabled),
      baselineScanEnabled: Boolean(r.baselineScanEnabled),
      baselineFrequency: r.baselineFrequency ?? "weekly",
      baselineFileLimit: Number(r.baselineFileLimit ?? 50),
      enabledPresets: Array.isArray(r.enabledPresets) ? r.enabledPresets : [],
      skipDrafts: typeof r.skipDrafts === "boolean" ? r.skipDrafts : null,
      skipLabelEnabled: r.skipLabelEnabled !== false,
      skipLabel: r.skipLabel ?? "skip-secureflow",
      commentOnClean: typeof r.commentOnClean === "boolean" ? r.commentOnClean : null,
      createdAt: toIso(r.createdAt) || "",
    })),
    pullRequests: (pullRequests as any[]).map((pr) => ({
      id: pr.id,
      githubId: serializeBigIntId(pr.githubId) ?? "",
      repositoryId: pr.repositoryId,
      prNumber: pr.prNumber,
      title: pr.title,
      state: pr.state,
      status: pr.status,
      authorLogin: pr.authorLogin ?? null,
      createdAt: toIso(pr.createdAt) || "",
    })),
    scanResults: (scanResults as any[]).map((sr) => ({
      id: sr.id,
      pullRequestId: sr.pullRequestId,
      headSha: sr.headSha ?? null,
      riskScore: sr.riskScore,
      policyDecision: sr.policyDecision,
      scanType: sr.scanType ?? "PR",
      createdAt: toIso(sr.createdAt) || "",
    })),
    findings: (findings as any[]).map((f) => ({
      id: f.id,
      scanResultId: f.scanResultId,
      type: f.type,
      severity: f.severity,
      fileLocation: f.fileLocation,
      lineStart: f.lineStart ?? null,
      lineEnd: f.lineEnd ?? null,
      codeSnippet: sanitizeExportFindingText(f.codeSnippet, {
        findingType: f.type,
        isCodeSnippet: true,
      }),
      explanation: sanitizeExportFindingText(f.explanation),
      remediation: sanitizeExportFindingText(f.remediation),
      fingerprint: f.fingerprint ?? "",
      cwe: f.cwe ?? null,
      complianceTags: Array.isArray(f.complianceTags) ? f.complianceTags : [],
      isBaseline: Boolean(f.isBaseline),
      suppressionStatus: f.suppressionStatus ?? null,
      createdAt: toIso(f.createdAt) || "",
    })),
    policies: {
      toggles: (policyToggles as any[]).map((t) => ({
        id: t.id,
        policyTemplateId: t.policyTemplateId,
        policyName: t.template?.name ?? null,
        isActive: Boolean(t.isActive),
        createdAt: toIso(t.createdAt) || "",
        updatedAt: toIso(t.updatedAt) || "",
      })),
      versions: (policyVersions as any[]).map((v) => ({
        id: v.id,
        policyTemplateId: v.policyTemplateId,
        versionNumber: v.versionNumber,
        name: v.name,
        description: v.description,
        severity: v.severity,
        action: v.action,
        rules: v.rules ?? null,
        helpUrl: v.helpUrl ?? null,
        guidance: v.guidance ?? null,
        createdAt: toIso(v.createdAt) || "",
      })),
    },
    auditEntries: (auditEntries as any[]).map((a) => ({
      id: a.id,
      action: a.action,
      resource: a.resource,
      decision: a.decision ?? null,
      metadata: stripSecretsFromMetadata(a.metadata),
      timestamp: toIso(a.timestamp) || "",
    })),
    apiTokens: (apiTokens as any[]).map((t) => ({
      id: t.id,
      name: t.name,
      tokenPrefix: t.tokenPrefix,
      scopes: Array.isArray(t.scopes) ? t.scopes : [],
      expiresAt: toIso(t.expiresAt),
      revokedAt: toIso(t.revokedAt),
      lastUsedAt: toIso(t.lastUsedAt),
      createdAt: toIso(t.createdAt) || "",
    })),
    outboundWebhooks: (outboundWebhooks as any[]).map((w) => ({
      id: w.id,
      url: scrubWebhookUrlCredentials(w.url),
      events: Array.isArray(w.events) ? w.events : [],
      description: w.description ?? null,
      enabled: Boolean(w.enabled),
      createdAt: toIso(w.createdAt) || "",
    })),
    savedViews: (savedViews as any[]).map((sv) => ({
      id: sv.id,
      name: sv.name,
      filters: sv.filters ?? {},
      createdAt: toIso(sv.createdAt) || "",
      updatedAt: toIso(sv.updatedAt) || "",
    })),
    findingTriages: (findingTriages as any[]).map((ft) => ({
      id: ft.id,
      repositoryId: ft.repositoryId,
      fingerprint: ft.fingerprint,
      status: ft.status,
      dismissalReason: ft.dismissalReason ?? null,
      note: ft.note ?? null,
      dismissedAt: toIso(ft.dismissedAt),
      resolvedAt: toIso(ft.resolvedAt),
      createdAt: toIso(ft.createdAt) || "",
    })),
    findingNotes: (findingNotes as any[]).map((fn) => ({
      id: fn.id,
      findingId: fn.findingId,
      text: fn.text,
      createdAt: toIso(fn.createdAt) || "",
    })),
    notifications: (notifications as any[]).map((n) => ({
      id: n.id,
      type: n.type,
      title: n.title,
      message: n.message,
      link: n.link ?? null,
      readAt: toIso(n.readAt),
      createdAt: toIso(n.createdAt) || "",
    })),
    securityDigests: (securityDigests as any[]).map((sd) => ({
      id: sd.id,
      startDate: toIso(sd.startDate) || "",
      endDate: toIso(sd.endDate) || "",
      newFindingsCount: Number(sd.newFindingsCount ?? 0),
      dismissedFindingsCount: Number(sd.dismissedFindingsCount ?? 0),
      resolvedFindingsCount: Number(sd.resolvedFindingsCount ?? 0),
      blockedPrsCount: Number(sd.blockedPrsCount ?? 0),
      sentAt: toIso(sd.sentAt),
      createdAt: toIso(sd.createdAt) || "",
    })),
    chatAlertChannels: (chatAlertChannels as any[]).map((ch) => ({
      id: ch.id,
      name: ch.name,
      provider: ch.provider,
      maskedUrl: ch.maskedUrl,
      minSeverity: ch.minSeverity,
      enabled: Boolean(ch.enabled),
      createdAt: toIso(ch.createdAt) || "",
    })),
    suppressionRules: (suppressionRules as any[]).map((sr) => ({
      id: sr.id,
      name: sr.name,
      ruleType: sr.ruleType,
      pattern: sr.pattern,
      reason: sr.reason ?? null,
      enabled: Boolean(sr.enabled),
      expiresAt: toIso(sr.expiresAt),
      createdAt: toIso(sr.createdAt) || "",
    })),
  };
}

export class AccountDeletionConfirmationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AccountDeletionConfirmationError";
  }
}

export interface DeleteMyAccountOptions {
  userId: string;
  confirmation: string;
  db?: typeof prisma | any;
  revokeOAuthToken?: (params: { provider: string; accessToken: string }) => Promise<void>;
  disconnectPersonalInstallation?: (githubLogin: string) => Promise<void>;
  revokeSessions?: (userId: string) => Promise<void>;
}

export interface DeleteMyAccountResult {
  deleted: boolean;
  alreadyDeleted: boolean;
  tokensRevoked: number;
  repositoriesRemoved: number;
  auditEntriesAnonymized: number;
  externalOAuthRevoked: boolean;
  installationDisconnected: boolean;
}

async function defaultRevokeOAuthToken(params: {
  provider: string;
  accessToken: string;
}): Promise<void> {
  if (params.provider !== "github") return;
  const clientId = process.env.GITHUB_CLIENT_ID?.trim();
  const clientSecret = process.env.GITHUB_CLIENT_SECRET?.trim();
  if (!clientId || !clientSecret || !params.accessToken) return;

  const apiUrl = getGitHubApiUrl();
  const basicAuth = Buffer.from(`${clientId}:${clientSecret}`).toString("base64");
  await fetch(`${apiUrl}/applications/${encodeURIComponent(clientId)}/token`, {
    method: "DELETE",
    headers: {
      Authorization: `Basic ${basicAuth}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ access_token: params.accessToken }),
  });
}

async function defaultDisconnectPersonalInstallation(githubLogin: string): Promise<void> {
  if (!githubLogin) return;
  if (!process.env.GITHUB_APP_ID?.trim() || !process.env.GITHUB_PRIVATE_KEY?.trim()) {
    return;
  }
  const appClient = createGitHubAppClient();
  const { data: installation } = await appClient.octokit.rest.apps.getUserInstallation({
    username: githubLogin,
  });
  const account = installation.account as
    { type?: string | null; login?: string | null } | null | undefined;
  if (
    installation?.id &&
    account?.type === "User" &&
    typeof account.login === "string" &&
    account.login.toLowerCase() === githubLogin.toLowerCase()
  ) {
    await appClient.octokit.rest.apps.deleteInstallation({
      installation_id: installation.id,
    });
  }
}

/**
 * Permanently erases a user's personal data, repositories, findings, tokens, and sessions
 * in an idempotent transaction, anonymizes audit/triage attribution, revokes tokens and
 * disconnects installations, and writes a minimal de-identified audit record (#2409).
 */
export async function deleteMyAccount(
  options: DeleteMyAccountOptions,
): Promise<DeleteMyAccountResult> {
  const { userId, confirmation } = options;
  if (!userId) {
    throw new AccountDeletionConfirmationError("User ID is required.");
  }

  const db = options.db ?? prisma;
  const trimmedConfirmation = (confirmation ?? "").trim();
  if (!trimmedConfirmation) {
    throw new AccountDeletionConfirmationError("Confirmation requires typing your account name.");
  }

  const existingUser = await db.user?.findUnique?.({
    where: { id: userId },
    select: {
      id: true,
      name: true,
      githubLogin: true,
      email: true,
      codename: true,
      accounts: {
        select: { provider: true, access_token: true },
      },
      repositories: {
        select: { id: true, fullName: true },
      },
    },
  });

  // Validate confirmation against the live account name when the user exists
  if (existingUser) {
    const expected = getExpectedAccountConfirmationName(existingUser);
    if (!expected || trimmedConfirmation !== expected) {
      throw new AccountDeletionConfirmationError(
        `Confirmation mismatch. Please type "${expected}" to confirm account deletion.`,
      );
    }
  }

  const oauthAccounts: Array<{ provider: string; access_token?: string | null }> = Array.isArray(
    existingUser?.accounts,
  )
    ? existingUser.accounts
    : [];
  const githubLogin: string | null = existingUser?.githubLogin ?? null;

  let txResult: {
    deletedCount: number;
    tokensRevoked: number;
    repositoriesRemoved: number;
    auditEntriesAnonymized: number;
  } = {
    deletedCount: 0,
    tokensRevoked: 0,
    repositoriesRemoved: 0,
    auditEntriesAnonymized: 0,
  };

  const runTx = async (tx: any) => {
    const repoRows: Array<{ id: string; fullName: string }> = Array.isArray(
      existingUser?.repositories,
    )
      ? existingUser.repositories
      : ((await tx.repository?.findMany?.({
          where: { userId },
          select: { id: true, fullName: true },
        })) ?? []);

    const repoIds = repoRows.map((r) => r.id).filter(Boolean);
    const repoFullNames = repoRows.map((r) => r.fullName).filter(Boolean);

    // 1. Delete user-scoped credentials, tokens, webhooks, views, preferences, notes, policy data
    const [tokenDel] = await Promise.all([
      tx.apiToken?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
      tx.session?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
      tx.account?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
      tx.outboundWebhook?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
      tx.chatAlertChannel?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
      tx.savedView?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
      tx.notification?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
      tx.securityDigest?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
      tx.findingNote?.deleteMany?.({ where: { authorId: userId } }) ??
        Promise.resolve({ count: 0 }),
      tx.userPolicyToggle?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
      tx.policyVersion?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
      tx.userRole?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
      tx.idempotencyKey?.deleteMany?.({ where: { userId } }) ?? Promise.resolve({ count: 0 }),
    ]);

    // 2. Clean webhook rows tied to user's repositories, then delete repositories (cascades PR/Scan/Finding)
    if (repoIds.length > 0) {
      await tx.webhookEvent?.deleteMany?.({ where: { repositoryId: { in: repoIds } } });
    }
    if (repoFullNames.length > 0) {
      await tx.webhookDelivery?.deleteMany?.({ where: { repository: { in: repoFullNames } } });
    }

    const repoDel = (await tx.repository?.deleteMany?.({ where: { userId } })) ?? { count: 0 };

    // 3. Anonymize remaining non-cascade user references across triage, suppressions, settings, audit logs
    await Promise.all([
      tx.findingTriage?.updateMany?.({
        where: { assigneeId: userId },
        data: { assigneeId: null },
      }) ?? Promise.resolve({ count: 0 }),
      tx.findingTriage?.updateMany?.({
        where: { dismissedById: userId },
        data: { dismissedById: null },
      }) ?? Promise.resolve({ count: 0 }),
      tx.findingTriage?.updateMany?.({
        where: { resolvedById: userId },
        data: { resolvedById: null },
      }) ?? Promise.resolve({ count: 0 }),
      tx.suppressionRule?.updateMany?.({
        where: { createdById: userId },
        data: { createdById: null },
      }) ?? Promise.resolve({ count: 0 }),
      tx.installationSettings?.updateMany?.({
        where: { updatedBy: userId },
        data: { updatedBy: null },
      }) ?? Promise.resolve({ count: 0 }),
    ]);

    const auditAnon = (await tx.auditLog?.updateMany?.({
      where: { userId },
      data: { userId: null },
    })) ?? { count: 0 };

    // 4. Delete the User record via deleteMany so concurrent or repeated retries are idempotent
    const deletedUser = (await tx.user?.deleteMany?.({ where: { id: userId } })) ?? { count: 0 };

    // 5. Write one minimal, non-PII audit entry only if a user row was actually removed
    if (deletedUser.count > 0 && tx.auditLog?.create) {
      const hashedUserId = crypto.createHash("sha256").update(userId).digest("hex").slice(0, 16);

      await tx.auditLog.create({
        data: sanitizeAuditLogInput({
          userId: null,
          action: "ACCOUNT_SELF_DELETE",
          resource: `user:${hashedUserId}`,
          decision: "DELETED",
          metadata: {
            repositoriesRemoved: repoDel.count ?? repoRows.length,
            tokensRevoked: tokenDel.count ?? 0,
            auditEntriesAnonymized: auditAnon.count ?? 0,
            erasedAt: new Date().toISOString(),
          },
        }),
      });
    }

    return {
      deletedCount: deletedUser.count ?? 0,
      tokensRevoked: tokenDel.count ?? 0,
      repositoriesRemoved: repoDel.count ?? repoRows.length,
      auditEntriesAnonymized: auditAnon.count ?? 0,
    };
  };

  if (typeof db.$transaction === "function") {
    txResult = await db.$transaction(runTx);
  } else {
    txResult = await runTx(db);
  }

  // Invalidate any cached/JWT session tokens immediately
  if (options.revokeSessions) {
    await options.revokeSessions(userId);
  } else {
    await markUserSessionRevoked(userId);
  }

  // Best-effort external token revocation and personal GitHub App installation disconnect
  let externalOAuthRevoked = false;
  const revokeTokenFn = options.revokeOAuthToken ?? defaultRevokeOAuthToken;
  for (const acct of oauthAccounts) {
    if (acct.access_token) {
      try {
        await revokeTokenFn({ provider: acct.provider, accessToken: acct.access_token });
        externalOAuthRevoked = true;
      } catch {
        // Non-fatal external revocation
      }
    }
  }

  let installationDisconnected = false;
  if (githubLogin) {
    const disconnectFn =
      options.disconnectPersonalInstallation ?? defaultDisconnectPersonalInstallation;
    try {
      await disconnectFn(githubLogin);
      installationDisconnected = true;
    } catch {
      // Non-fatal if installation is already absent, shared org, or API offline
    }
  }

  return {
    deleted: true,
    alreadyDeleted: txResult.deletedCount === 0,
    tokensRevoked: txResult.tokensRevoked,
    repositoriesRemoved: txResult.repositoriesRemoved,
    auditEntriesAnonymized: txResult.auditEntriesAnonymized,
    externalOAuthRevoked,
    installationDisconnected,
  };
}
