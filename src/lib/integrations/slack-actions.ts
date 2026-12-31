import crypto from "node:crypto";
import type { PrismaClient } from "@prisma/client";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { can, getUserRole, type UserRoleLike } from "@/lib/auth/permissions";
import { maskFindingText, maskSecrets } from "@/lib/armor/secret-masking";
import { buildFindingIssueTemplate, createGitHubIssue } from "@/lib/github/issue-creator";
import { dispatchOutboundWebhook } from "@/lib/queue/outbound-dispatch";
import * as redisModule from "@/lib/redis";
import { severityBadge } from "@/lib/severity";

export const SLACK_INTERACTION_ACTION_IDS = {
  DISMISS_FALSE_POSITIVE: "sf_dismiss_fp",
  ASSIGN_TO_ME: "sf_assign_self",
  CREATE_ISSUE: "sf_create_issue",
} as const;

export type SlackInteractionActionId =
  (typeof SLACK_INTERACTION_ACTION_IDS)[keyof typeof SLACK_INTERACTION_ACTION_IDS];

export const TRACKED_SLACK_ACTIONS = new Set<string>(Object.values(SLACK_INTERACTION_ACTION_IDS));

/** Slack official signing replay tolerance: 5 minutes (300 seconds). */
export const DEFAULT_SLACK_TIMESTAMP_TOLERANCE_SECONDS = 300;
export const MAX_SLACK_ACTION_VALUE_CHARS = 1_900;

export interface SlackActionContextValue {
  v: 1;
  repositoryId?: string;
  repositoryFullName: string;
  prNumber?: number;
  scanResultId?: string;
  findingId?: string;
  fingerprint?: string;
}

export interface SlackButtonElement {
  type: "button";
  text: { type: "plain_text"; text: string; emoji?: boolean };
  action_id?: string;
  value?: string;
  url?: string;
  style?: "primary" | "danger";
}

export interface SlackBlock {
  type: string;
  [key: string]: unknown;
}

export interface SlackActionSignatureVerifyInput {
  rawBody: string;
  signatureHeader: string | null | undefined;
  timestampHeader: string | null | undefined;
  signingSecret: string | null | undefined;
  nowSeconds?: number;
  maxAgeSeconds?: number;
  skipReplayCache?: boolean;
  replayStore?: {
    claim: (key: string, ttlSeconds: number) => Promise<boolean>;
  };
}

export type SlackSignatureVerifyResult =
  | { valid: true; timestampSeconds: number; replayKey: string }
  | {
      valid: false;
      reasonCode:
        | "missing_secret"
        | "missing_headers"
        | "invalid_timestamp"
        | "timestamp_expired"
        | "invalid_signature"
        | "replay_detected";
      error: string;
      statusCode: 401 | 500;
    };

const inMemoryReplayCache = new Map<string, number>();

export function resetSlackReplayCacheForTest(): void {
  inMemoryReplayCache.clear();
}

async function claimSlackReplayKey(
  key: string,
  ttlSeconds: number,
  customStore?: { claim: (key: string, ttlSeconds: number) => Promise<boolean> },
): Promise<boolean> {
  if (customStore) {
    return customStore.claim(key, ttlSeconds);
  }

  const redis = (redisModule as { redis?: { set?: (...args: unknown[]) => Promise<unknown> } })
    .redis;
  if (redis && typeof redis.set === "function") {
    try {
      const res = await redis.set(key, "1", "EX", ttlSeconds, "NX");
      return res === "OK";
    } catch {
      // Fall through to bounded in-memory replay window check
    }
  }

  const nowMs = Date.now();
  for (const [k, exp] of inMemoryReplayCache.entries()) {
    if (exp <= nowMs) inMemoryReplayCache.delete(k);
  }
  if (inMemoryReplayCache.has(key)) {
    return false;
  }
  inMemoryReplayCache.set(key, nowMs + ttlSeconds * 1000);
  return true;
}

/**
 * Verifies Slack request HMAC-SHA256 signature (`v0=...`), enforces the 5-minute
 * timestamp freshness window, and rejects replayed request signatures.
 */
export async function verifySlackRequestSignature(
  input: SlackActionSignatureVerifyInput,
): Promise<SlackSignatureVerifyResult> {
  const secret = input.signingSecret?.trim();
  if (!secret) {
    return {
      valid: false,
      reasonCode: "missing_secret",
      error: "SLACK_SIGNING_SECRET is not configured.",
      statusCode: 500,
    };
  }

  const sig = input.signatureHeader?.trim() ?? "";
  const tsRaw = input.timestampHeader?.trim() ?? "";
  if (!sig || !tsRaw) {
    return {
      valid: false,
      reasonCode: "missing_headers",
      error: "Missing Slack signature or timestamp headers.",
      statusCode: 401,
    };
  }

  if (!/^\d+$/.test(tsRaw)) {
    return {
      valid: false,
      reasonCode: "invalid_timestamp",
      error: "Malformed Slack request timestamp.",
      statusCode: 401,
    };
  }

  const timestampSeconds = Number.parseInt(tsRaw, 10);
  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const maxAge = input.maxAgeSeconds ?? DEFAULT_SLACK_TIMESTAMP_TOLERANCE_SECONDS;

  if (!Number.isFinite(timestampSeconds) || Math.abs(nowSeconds - timestampSeconds) > maxAge) {
    return {
      valid: false,
      reasonCode: "timestamp_expired",
      error: "Slack request timestamp is outside the allowed replay window.",
      statusCode: 401,
    };
  }

  if (!/^v0=[0-9a-f]{64}$/i.test(sig)) {
    return {
      valid: false,
      reasonCode: "invalid_signature",
      error: "Invalid Slack request signature format.",
      statusCode: 401,
    };
  }

  const baseString = `v0:${timestampSeconds}:${input.rawBody}`;
  const expectedSig = `v0=${crypto.createHmac("sha256", secret).update(baseString, "utf8").digest("hex")}`;

  const providedBuf = Buffer.from(sig.toLowerCase(), "utf8");
  const expectedBuf = Buffer.from(expectedSig.toLowerCase(), "utf8");

  if (
    providedBuf.length !== expectedBuf.length ||
    !crypto.timingSafeEqual(providedBuf, expectedBuf)
  ) {
    return {
      valid: false,
      reasonCode: "invalid_signature",
      error: "Slack request signature mismatch.",
      statusCode: 401,
    };
  }

  const bodyDigest = crypto.createHash("sha256").update(input.rawBody, "utf8").digest("hex");
  const replayKey = `slack:replay:${timestampSeconds}:${bodyDigest}`;

  if (!input.skipReplayCache) {
    const acquired = await claimSlackReplayKey(replayKey, maxAge, input.replayStore);
    if (!acquired) {
      return {
        valid: false,
        reasonCode: "replay_detected",
        error: "Replayed Slack interactive request rejected.",
        statusCode: 401,
      };
    }
  }

  return { valid: true, timestampSeconds, replayKey };
}

/**
 * Serializes compact, secret-free action metadata for Slack interactive button `value`.
 */
export function encodeSlackActionContext(ctx: Omit<SlackActionContextValue, "v">): string {
  const payload: SlackActionContextValue = {
    v: 1,
    repositoryFullName: ctx.repositoryFullName,
    ...(ctx.repositoryId ? { repositoryId: ctx.repositoryId } : {}),
    ...(typeof ctx.prNumber === "number" && Number.isFinite(ctx.prNumber)
      ? { prNumber: Math.trunc(ctx.prNumber) }
      : {}),
    ...(ctx.scanResultId ? { scanResultId: ctx.scanResultId } : {}),
    ...(ctx.findingId ? { findingId: ctx.findingId } : {}),
    ...(ctx.fingerprint ? { fingerprint: ctx.fingerprint } : {}),
  };
  const encoded = JSON.stringify(payload);
  if (encoded.length <= MAX_SLACK_ACTION_VALUE_CHARS) {
    return encoded;
  }
  return JSON.stringify({
    v: 1,
    repositoryFullName: ctx.repositoryFullName,
    ...(typeof ctx.prNumber === "number" ? { prNumber: Math.trunc(ctx.prNumber) } : {}),
  });
}

/**
 * Builds interactive Block Kit triage buttons (`Dismiss as FP`, `Assign to Me`, `Create Issue`)
 * carrying only non-sensitive finding/PR context.
 */
export function buildSlackInteractiveButtons(
  ctx: Omit<SlackActionContextValue, "v">,
): SlackButtonElement[] {
  const value = encodeSlackActionContext(ctx);
  return [
    {
      type: "button",
      text: { type: "plain_text", text: "Dismiss as FP", emoji: true },
      action_id: SLACK_INTERACTION_ACTION_IDS.DISMISS_FALSE_POSITIVE,
      value,
      style: "danger",
    },
    {
      type: "button",
      text: { type: "plain_text", text: "Assign to Me", emoji: true },
      action_id: SLACK_INTERACTION_ACTION_IDS.ASSIGN_TO_ME,
      value,
    },
    {
      type: "button",
      text: { type: "plain_text", text: "Create Issue", emoji: true },
      action_id: SLACK_INTERACTION_ACTION_IDS.CREATE_ISSUE,
      value,
    },
  ];
}

/**
 * Parses Slack's `application/x-www-form-urlencoded` (`payload=...`) or raw JSON body.
 */
export function parseSlackInteractionBody(rawBody: string, contentType?: string | null): unknown {
  const ct = (contentType || "").toLowerCase();
  if (ct.includes("application/x-www-form-urlencoded") || rawBody.startsWith("payload=")) {
    const params = new URLSearchParams(rawBody);
    const payloadStr = params.get("payload");
    if (!payloadStr) return null;
    return JSON.parse(payloadStr);
  }
  return JSON.parse(rawBody);
}

export interface ParsedSlackInteraction {
  actionId: SlackInteractionActionId;
  slackUserId: string;
  slackUsername: string;
  slackEmail?: string;
  teamId?: string;
  responseUrl?: string;
  originalBlocks: SlackBlock[];
  originalText?: string;
  context: SlackActionContextValue;
}

export function parseSlackInteractionPayload(raw: unknown): ParsedSlackInteraction | null {
  if (!raw || typeof raw !== "object") return null;
  const p = raw as Record<string, any>;
  if (p.type !== "block_actions") return null;
  if (!Array.isArray(p.actions) || p.actions.length === 0) return null;

  const firstAction = p.actions[0] as Record<string, any>;
  const actionId = typeof firstAction?.action_id === "string" ? firstAction.action_id.trim() : "";
  if (!TRACKED_SLACK_ACTIONS.has(actionId)) return null;

  const rawValue = typeof firstAction?.value === "string" ? firstAction.value.trim() : "";
  if (!rawValue) return null;
  let context: SlackActionContextValue;
  try {
    const parsedVal = JSON.parse(rawValue) as Partial<SlackActionContextValue>;
    if (
      !parsedVal ||
      typeof parsedVal.repositoryFullName !== "string" ||
      !parsedVal.repositoryFullName.trim()
    ) {
      return null;
    }
    context = {
      v: 1,
      repositoryFullName: parsedVal.repositoryFullName.trim(),
      ...(typeof parsedVal.repositoryId === "string"
        ? { repositoryId: parsedVal.repositoryId }
        : {}),
      ...(typeof parsedVal.prNumber === "number" ? { prNumber: parsedVal.prNumber } : {}),
      ...(typeof parsedVal.scanResultId === "string"
        ? { scanResultId: parsedVal.scanResultId }
        : {}),
      ...(typeof parsedVal.findingId === "string" ? { findingId: parsedVal.findingId } : {}),
      ...(typeof parsedVal.fingerprint === "string" ? { fingerprint: parsedVal.fingerprint } : {}),
    };
  } catch {
    return null;
  }

  const slackUser = (p.user ?? {}) as Record<string, any>;
  const slackUserId = typeof slackUser.id === "string" ? slackUser.id.trim() : "";
  if (!slackUserId) return null;

  const slackUsername =
    (typeof slackUser.username === "string" && slackUser.username.trim()) ||
    (typeof slackUser.name === "string" && slackUser.name.trim()) ||
    slackUserId;
  const slackEmail =
    typeof slackUser.email === "string" && slackUser.email.trim()
      ? slackUser.email.trim().toLowerCase()
      : undefined;

  const teamId = typeof p.team?.id === "string" ? p.team.id.trim() : undefined;
  const responseUrl =
    typeof p.response_url === "string" && p.response_url.trim() ? p.response_url.trim() : undefined;

  const originalBlocks = Array.isArray(p.message?.blocks) ? (p.message.blocks as SlackBlock[]) : [];
  const originalText = typeof p.message?.text === "string" ? p.message.text : undefined;

  return {
    actionId: actionId as SlackInteractionActionId,
    slackUserId,
    slackUsername,
    slackEmail,
    teamId,
    responseUrl,
    originalBlocks,
    originalText,
    context,
  };
}

export interface SlackUserMappingDeps {
  /** Optional explicit map of Slack User ID (`U123`) -> SecureFlow email or userId. */
  slackUserMap?: Record<string, string>;
  /** Optional lookup to fetch verified Slack user email from Slack API (`users.info`). */
  lookupSlackUserEmail?: (slackUserId: string) => Promise<string | null>;
}

interface ResolvedInstallationMember {
  userId: string;
  email: string | null;
  name: string | null;
  role: string | undefined;
  roles: string[] | undefined;
  organizationRole: string | null;
  organizationSlug: string | null;
}

function loadSlackUserMapFromEnv(envMap?: Record<string, string>): Record<string, string> {
  if (envMap) return envMap;
  const raw = process.env.SLACK_USER_MAP_JSON?.trim();
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, string>) : {};
  } catch {
    return {};
  }
}

/**
 * Maps a Slack actor to a SecureFlow `User` and verifies installation/organization
 * membership against the target repository (`repoOwnerUserId` / shared `OrganizationMember`).
 */
export async function resolveMappedSlackInstallationMember(params: {
  slackUserId: string;
  slackUsername: string;
  slackEmail?: string;
  repositoryId: string;
  repoOwnerUserId: string;
  db: Pick<PrismaClient, "user" | "organizationMember">;
  mappingDeps?: SlackUserMappingDeps;
}): Promise<{ member: ResolvedInstallationMember } | { error: string }> {
  const { slackUserId, slackUsername, slackEmail, repoOwnerUserId, db, mappingDeps } = params;

  const userMap = loadSlackUserMapFromEnv(mappingDeps?.slackUserMap);
  const mappedIdentifier = userMap[slackUserId]?.trim();

  let emailCandidate = slackEmail;
  if (!emailCandidate && mappedIdentifier && mappedIdentifier.includes("@")) {
    emailCandidate = mappedIdentifier.toLowerCase();
  } else if (!emailCandidate && mappingDeps?.lookupSlackUserEmail) {
    const fetched = await mappingDeps.lookupSlackUserEmail(slackUserId).catch(() => null);
    if (fetched) emailCandidate = fetched.trim().toLowerCase();
  }

  let candidateUser: {
    id: string;
    email: string | null;
    name: string | null;
    githubLogin?: string | null;
    role?: string;
    roles?: Array<{ role?: { name?: string } }> | string[];
  } | null = null;

  const userModel = db.user as unknown as {
    findUnique?: (args: any) => Promise<any>;
    findFirst?: (args: any) => Promise<any>;
  };

  if (
    mappedIdentifier &&
    !mappedIdentifier.includes("@") &&
    typeof userModel.findUnique === "function"
  ) {
    candidateUser = await userModel.findUnique({
      where: { id: mappedIdentifier },
      include: { roles: { include: { role: true } }, organizationMembership: true },
    });
  }

  if (!candidateUser && emailCandidate && typeof userModel.findFirst === "function") {
    candidateUser = await userModel.findFirst({
      where: { email: { equals: emailCandidate, mode: "insensitive" } },
      include: { roles: { include: { role: true } }, organizationMembership: true },
    });
  }

  if (!candidateUser && slackUsername && typeof userModel.findFirst === "function") {
    candidateUser = await userModel.findFirst({
      where: {
        OR: [{ githubLogin: slackUsername }, { name: slackUsername }],
      },
      include: { roles: { include: { role: true } }, organizationMembership: true },
    });
  }

  if (!candidateUser) {
    return {
      error: `Slack user @${slackUsername} (${slackUserId}) is not mapped to any SecureFlow account.`,
    };
  }

  const orgMemberModel = db.organizationMember as unknown as {
    findFirst?: (args: any) => Promise<any>;
  };

  const isRepoOwner = candidateUser.id === repoOwnerUserId;
  let organizationRole: string | null =
    (candidateUser as any)?.organizationMembership?.role ?? null;
  let organizationSlug: string | null =
    (candidateUser as any)?.organizationMembership?.organizationSlug ?? null;

  if (typeof orgMemberModel?.findFirst === "function") {
    const ownerOrg = await orgMemberModel.findFirst({
      where: { userId: repoOwnerUserId },
      select: { organizationSlug: true, role: true },
    });

    if (ownerOrg?.organizationSlug) {
      const userOrg = await orgMemberModel.findFirst({
        where: {
          userId: candidateUser.id,
          organizationSlug: ownerOrg.organizationSlug,
        },
        select: { organizationSlug: true, role: true },
      });

      if (!userOrg && !isRepoOwner) {
        return {
          error: `User @${slackUsername} is not a member of this repository's installation (${ownerOrg.organizationSlug}).`,
        };
      }
      if (userOrg) {
        organizationRole = userOrg.role;
        organizationSlug = userOrg.organizationSlug;
      }
    } else if (!isRepoOwner) {
      const anyMember = await orgMemberModel.findFirst({
        where: { userId: candidateUser.id },
        select: { organizationSlug: true, role: true },
      });
      if (!anyMember) {
        return {
          error: `User @${slackUsername} is not an installation member for this repository.`,
        };
      }
      organizationRole = anyMember.role;
      organizationSlug = anyMember.organizationSlug;
    }
  } else if (!isRepoOwner && !organizationRole) {
    return {
      error: `User @${slackUsername} is not an installation member for this repository.`,
    };
  }

  const rawRoles = Array.isArray((candidateUser as any).roles)
    ? (candidateUser as any).roles
        .map((r: any) => (typeof r === "string" ? r : r?.role?.name))
        .filter((r: unknown): r is string => typeof r === "string")
    : undefined;

  return {
    member: {
      userId: candidateUser.id,
      email: candidateUser.email ?? null,
      name: candidateUser.name ?? null,
      role: (candidateUser as any).role,
      roles: rawRoles,
      organizationRole,
      organizationSlug,
    },
  };
}

function assertValidSlackResponseUrl(rawUrl: string): URL | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return null;
    if (parsed.hostname.toLowerCase() !== "hooks.slack.com") return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.port && parsed.port !== "443") return null;
    return parsed;
  } catch {
    return null;
  }
}

export function buildUpdatedSlackMessage(params: {
  originalBlocks: readonly SlackBlock[];
  originalText?: string;
  actorDisplay: string;
  statusLine: string;
  keepRemainingActions?: readonly SlackButtonElement[];
}): { replace_original: true; text: string; blocks: SlackBlock[] } {
  const withoutOldActionStatus = params.originalBlocks.filter(
    (b) => !(b.type === "context" && b.block_id === "sf_action_status"),
  );

  const nextBlocks: SlackBlock[] = withoutOldActionStatus.map((block) => {
    if (block.type !== "actions" || !Array.isArray(block.elements)) {
      return block;
    }
    const nonInteractive = (block.elements as SlackButtonElement[]).filter(
      (el) => !el.action_id || !TRACKED_SLACK_ACTIONS.has(el.action_id),
    );
    const updatedElements = [...nonInteractive, ...(params.keepRemainingActions ?? [])];
    return {
      ...block,
      elements: updatedElements,
    };
  });

  nextBlocks.push({
    type: "context",
    block_id: "sf_action_status",
    elements: [
      {
        type: "mrkdwn",
        text: `${params.statusLine} · Triggered via Slack by *${params.actorDisplay}*`,
      },
    ],
  });

  return {
    replace_original: true,
    text: `${params.originalText || "SecureFlow Security Alert"} — ${params.statusLine}`,
    blocks: nextBlocks,
  };
}

export interface HandleSlackInteractionParams {
  parsed: ParsedSlackInteraction;
  db: Pick<
    PrismaClient,
    | "repository"
    | "pullRequest"
    | "scanResult"
    | "finding"
    | "findingTriage"
    | "auditLog"
    | "user"
    | "organizationMember"
  >;
  mappingDeps?: SlackUserMappingDeps;
  githubOptions?: { octokitClient?: any };
  sendResponseUrlFn?: (url: string, payload: Record<string, unknown>) => Promise<void>;
}

export interface HandleSlackInteractionResult {
  statusCode: 200 | 400 | 403 | 404;
  ok: boolean;
  actionId: SlackInteractionActionId;
  mappedUserId?: string;
  role?: string;
  affectedCount?: number;
  issueUrl?: string;
  issueNumber?: number;
  slackResponseBody: Record<string, unknown>;
}

/**
 * Executes a verified Slack interactive triage action with installation member
 * mapping, dashboard RBAC permission checks, Vault Log auditing, and message updates.
 */
export async function handleSlackInteractiveAction(
  params: HandleSlackInteractionParams,
): Promise<HandleSlackInteractionResult> {
  const { parsed, db } = params;
  const ctx = parsed.context;

  const repo = ctx.repositoryId
    ? await (db.repository as any).findUnique({
        where: { id: ctx.repositoryId },
        select: { id: true, fullName: true, userId: true },
      })
    : await (db.repository as any).findUnique({
        where: { fullName: ctx.repositoryFullName },
        select: { id: true, fullName: true, userId: true },
      });

  if (!repo) {
    return {
      statusCode: 404,
      ok: false,
      actionId: parsed.actionId,
      slackResponseBody: {
        response_type: "ephemeral",
        replace_original: false,
        text: `Repository \`${ctx.repositoryFullName}\` was not found in SecureFlow.`,
      },
    };
  }

  const mapping = await resolveMappedSlackInstallationMember({
    slackUserId: parsed.slackUserId,
    slackUsername: parsed.slackUsername,
    slackEmail: parsed.slackEmail,
    repositoryId: repo.id,
    repoOwnerUserId: repo.userId,
    db,
    mappingDeps: params.mappingDeps,
  });

  if ("error" in mapping) {
    await (db.auditLog as any).create({
      data: sanitizeAuditLogInput({
        userId: repo.userId,
        action: "SLACK_ACTION_DENIED",
        resource: `${repo.fullName}${ctx.prNumber ? `#${ctx.prNumber}` : ""}`,
        decision: "DENIED",
        metadata: {
          repositoryId: repo.id,
          actionId: parsed.actionId,
          slackUserId: parsed.slackUserId,
          slackUsername: parsed.slackUsername,
          teamId: parsed.teamId ?? null,
          reason: mapping.error,
        },
      }),
    });

    return {
      statusCode: 403,
      ok: false,
      actionId: parsed.actionId,
      slackResponseBody: {
        response_type: "ephemeral",
        replace_original: false,
        text: `⛔ ${mapping.error}`,
      },
    };
  }

  const { member } = mapping;
  const userLike: UserRoleLike = {
    id: member.userId,
    role: member.role,
    roles: member.roles,
    organizationRole: member.organizationRole,
    email: member.email,
  };
  const resolvedRole = getUserRole(userLike);

  const requiredPermission =
    parsed.actionId === SLACK_INTERACTION_ACTION_IDS.DISMISS_FALSE_POSITIVE
      ? "findings:dismiss"
      : parsed.actionId === SLACK_INTERACTION_ACTION_IDS.ASSIGN_TO_ME
        ? "findings:assign"
        : "findings:create_issue";

  if (!can(userLike, repo.id, requiredPermission)) {
    await (db.auditLog as any).create({
      data: sanitizeAuditLogInput({
        userId: member.userId,
        action: "SLACK_ACTION_DENIED",
        resource: `${repo.fullName}${ctx.prNumber ? `#${ctx.prNumber}` : ""}`,
        decision: "DENIED",
        metadata: {
          repositoryId: repo.id,
          actionId: parsed.actionId,
          requiredPermission,
          role: resolvedRole,
          slackUserId: parsed.slackUserId,
          slackUsername: parsed.slackUsername,
        },
      }),
    });

    return {
      statusCode: 403,
      ok: false,
      actionId: parsed.actionId,
      mappedUserId: member.userId,
      role: resolvedRole,
      slackResponseBody: {
        response_type: "ephemeral",
        replace_original: false,
        text: `⛔ Permission denied: role \`${resolvedRole}\` cannot execute \`${requiredPermission}\`.`,
      },
    };
  }

  // Locate target findings (by explicit findingId, scanResultId, or latest scan for repo + prNumber)
  let targetFindings: Array<Record<string, any>> = [];
  if (ctx.findingId && typeof (db.finding as any).findFirst === "function") {
    const single = await (db.finding as any).findFirst({
      where: {
        id: ctx.findingId,
        scanResult: { pullRequest: { repositoryId: repo.id } },
      },
    });
    if (single) targetFindings = [single];
  } else {
    const scanWhere = ctx.scanResultId
      ? { id: ctx.scanResultId, pullRequest: { repositoryId: repo.id } }
      : ctx.prNumber
        ? { pullRequest: { repositoryId: repo.id, prNumber: ctx.prNumber } }
        : { pullRequest: { repositoryId: repo.id } };
    const latestScan = await (db.scanResult as any).findFirst({
      where: scanWhere,
      orderBy: { createdAt: "desc" },
      include: { findings: true },
    });
    targetFindings = Array.isArray(latestScan?.findings) ? latestScan.findings : [];
  }

  const actionable = targetFindings.filter((f) => !f.isShadow);
  if (actionable.length === 0) {
    return {
      statusCode: 404,
      ok: false,
      actionId: parsed.actionId,
      mappedUserId: member.userId,
      role: resolvedRole,
      slackResponseBody: {
        response_type: "ephemeral",
        replace_original: false,
        text: "No open findings were found for this Slack alert.",
      },
    };
  }

  const actorLabel = member.name || member.email || `@${parsed.slackUsername}`;
  let statusLine = "";
  let issueUrl: string | undefined;
  let issueNumber: number | undefined;
  let affectedCount = 0;

  if (parsed.actionId === SLACK_INTERACTION_ACTION_IDS.DISMISS_FALSE_POSITIVE) {
    const withFp = actionable.filter(
      (f) => typeof f.fingerprint === "string" && f.fingerprint.trim(),
    );
    const now = new Date();
    for (const f of withFp) {
      await (db.findingTriage as any).upsert({
        where: {
          repositoryId_fingerprint: {
            repositoryId: repo.id,
            fingerprint: f.fingerprint,
          },
        },
        update: {
          status: "FALSE_POSITIVE",
          dismissalReason: "FALSE_POSITIVE",
          dismissedAt: now,
          dismissedById: member.userId,
          resolvedById: member.userId,
          note: `Dismissed as false positive via Slack by ${actorLabel}`,
        },
        create: {
          repositoryId: repo.id,
          fingerprint: f.fingerprint,
          status: "FALSE_POSITIVE",
          dismissalReason: "FALSE_POSITIVE",
          dismissedAt: now,
          dismissedById: member.userId,
          resolvedById: member.userId,
          note: `Dismissed as false positive via Slack by ${actorLabel}`,
        },
      });
    }
    affectedCount = withFp.length;
    statusLine = `✅ Dismissed *${affectedCount}* finding(s) as False Positive`;

    await (db.auditLog as any).create({
      data: sanitizeAuditLogInput({
        userId: member.userId,
        action: "SLACK_ACTION_DISMISS_FALSE_POSITIVE",
        resource: `${repo.fullName}${ctx.prNumber ? `#${ctx.prNumber}` : ""}`,
        decision: "DISMISSED",
        metadata: {
          repositoryId: repo.id,
          role: resolvedRole,
          slackUserId: parsed.slackUserId,
          affectedCount,
          fingerprints: withFp.map((f) => f.fingerprint),
        },
      }),
    });
  } else if (parsed.actionId === SLACK_INTERACTION_ACTION_IDS.ASSIGN_TO_ME) {
    const withFp = actionable.filter(
      (f) => typeof f.fingerprint === "string" && f.fingerprint.trim(),
    );
    for (const f of withFp) {
      await (db.findingTriage as any).upsert({
        where: {
          repositoryId_fingerprint: {
            repositoryId: repo.id,
            fingerprint: f.fingerprint,
          },
        },
        update: {
          assigneeId: member.userId,
          note: `Assigned via Slack by ${actorLabel}`,
        },
        create: {
          repositoryId: repo.id,
          fingerprint: f.fingerprint,
          status: "OPEN",
          assigneeId: member.userId,
          note: `Assigned via Slack by ${actorLabel}`,
        },
      });
    }
    affectedCount = withFp.length;
    statusLine = `👤 Assigned *${affectedCount}* finding(s) to ${actorLabel}`;

    await (db.auditLog as any).create({
      data: sanitizeAuditLogInput({
        userId: member.userId,
        action: "SLACK_ACTION_ASSIGN_SELF",
        resource: `${repo.fullName}${ctx.prNumber ? `#${ctx.prNumber}` : ""}`,
        decision: "ASSIGNED",
        metadata: {
          repositoryId: repo.id,
          role: resolvedRole,
          assigneeId: member.userId,
          slackUserId: parsed.slackUserId,
          affectedCount,
        },
      }),
    });
  } else {
    // CREATE_ISSUE
    const unlinked = actionable.filter((f) => !f.issueUrl);
    if (unlinked.length === 0) {
      issueUrl = String(actionable.find((f) => f.issueUrl)?.issueUrl || "");
      statusLine = issueUrl
        ? `📌 Already tracked in GitHub issue: <${issueUrl}|View Issue>`
        : "📌 Findings are already linked to a GitHub issue";
    } else {
      const [owner, repoName] = repo.fullName.split("/");
      const first = unlinked[0]!;
      const template =
        unlinked.length === 1
          ? buildFindingIssueTemplate({
              id: first.id,
              type: first.type,
              severity: first.severity,
              fileLocation: first.fileLocation,
              lineStart: first.lineStart,
              lineEnd: first.lineEnd,
              codeSnippet: first.codeSnippet,
              explanation: first.explanation,
              remediation: first.remediation,
              repositoryFullName: repo.fullName,
              pullRequestNumber: ctx.prNumber ?? null,
            })
          : {
              title: maskSecrets(
                `[Security] ${unlinked.length} findings in ${repo.fullName}${ctx.prNumber ? ` PR #${ctx.prNumber}` : ""}`,
              ),
              body: maskSecrets(
                unlinked
                  .slice(0, 15)
                  .map(
                    (f) =>
                      `- ${severityBadge(f.severity)} **${f.type}** (\`${f.fileLocation}${f.lineStart ? `:${f.lineStart}` : ""}\`): ${maskFindingText(f.explanation || f.type).slice(0, 160)}`,
                  )
                  .join("\n"),
              ),
              labels: ["security", "secureflow"],
            };

      const created = await createGitHubIssue(
        {
          owner: owner || repo.fullName,
          repo: repoName || repo.fullName,
          title: template.title,
          body: template.body,
          labels: template.labels,
        },
        params.githubOptions ?? {},
      );
      issueUrl = created.url;
      issueNumber = created.number;
      affectedCount = unlinked.length;

      for (const f of unlinked) {
        await (db.finding as any).update({
          where: { id: f.id },
          data: { issueUrl: created.url },
        });
      }

      statusLine = `📌 Created GitHub tracking issue <${created.url}|#${created.number}> for *${unlinked.length}* finding(s)`;

      await (db.auditLog as any).create({
        data: sanitizeAuditLogInput({
          userId: member.userId,
          action: "SLACK_ACTION_CREATE_ISSUE",
          resource: `${repo.fullName}${ctx.prNumber ? `#${ctx.prNumber}` : ""}`,
          decision: "CREATED",
          metadata: {
            repositoryId: repo.id,
            role: resolvedRole,
            slackUserId: parsed.slackUserId,
            issueUrl: created.url,
            issueNumber: created.number,
            affectedCount: unlinked.length,
          },
        }),
      });
    }
  }

  const remainingButtons = buildSlackInteractiveButtons(ctx).filter(
    (btn) => btn.action_id !== parsed.actionId,
  );
  const updatedMessage = buildUpdatedSlackMessage({
    originalBlocks: parsed.originalBlocks,
    originalText: parsed.originalText,
    actorDisplay: actorLabel,
    statusLine,
    keepRemainingActions: remainingButtons,
  });

  if (parsed.responseUrl) {
    const validResponseUrl = assertValidSlackResponseUrl(parsed.responseUrl);
    if (validResponseUrl) {
      if (params.sendResponseUrlFn) {
        await params.sendResponseUrlFn(validResponseUrl.toString(), updatedMessage);
      } else {
        await dispatchOutboundWebhook(
          {
            url: validResponseUrl.toString(),
            payload: updatedMessage as unknown as Record<string, unknown>,
          },
          {
            config: {
              allowedHosts: ["hooks.slack.com"],
              allowInsecureHttp: false,
              allowPrivateNetworks: false,
              timeoutMs: 5000,
              maxResponseBytes: 1024 * 1024,
            },
          },
        ).catch(() => {});
      }
    }
  }

  return {
    statusCode: 200,
    ok: true,
    actionId: parsed.actionId,
    mappedUserId: member.userId,
    role: resolvedRole,
    affectedCount,
    ...(issueUrl ? { issueUrl } : {}),
    ...(issueNumber !== undefined ? { issueNumber } : {}),
    slackResponseBody: updatedMessage,
  };
}
