import type { PrismaClient } from "@prisma/client";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { can, getUserRole, type InstallationRole, type UserRoleLike } from "@/lib/auth/permissions";
import { maskFindingText, maskSecrets } from "@/lib/armor/secret-masking";
import {
  buildFindingIssueTemplate,
  createGitHubIssue,
  normalizeIssueLabels,
} from "@/lib/github/issue-creator";
import { hasWriteCollaboratorAccess } from "@/lib/github/rescan-command";
import {
  SECUREFLOW_COMMENT_MARKER,
  formatScanMetadata,
  upsertSecureFlowComment,
} from "@/lib/github/sticky-comment";
import { buildScanCheckRunOutput, SCAN_CHECK_NAME } from "@/lib/scanner/check-run";
import { severityBadge } from "@/lib/severity";

export const CHECK_RUN_ACTION_IDS = {
  DISMISS_FINDINGS: "dismiss_findings",
  CREATE_ISSUE: "create_issue",
} as const;

export type CheckRunActionIdentifier =
  (typeof CHECK_RUN_ACTION_IDS)[keyof typeof CHECK_RUN_ACTION_IDS];

export const TRACKED_CHECK_RUN_ACTIONS = new Set<string>(Object.values(CHECK_RUN_ACTION_IDS));

/** GitHub Checks API caps check run actions at 3 per Check Run update/create. */
export const MAX_CHECK_RUN_ACTIONS = 3;
export const MAX_CHECK_ACTION_LABEL_CHARS = 20;
export const MAX_CHECK_ACTION_DESC_CHARS = 40;
export const MAX_CHECK_ACTION_ID_CHARS = 20;

export interface CheckRunRequestedActionItem {
  label: string;
  description: string;
  identifier: CheckRunActionIdentifier;
}

export interface BuildCheckRunRequestedActionsInput {
  findingsCount: number;
  repositoryId?: string | null;
  actor?: UserRoleLike | string | null;
  /** GitHub collaborator permission string (`admin`, `maintain`, `write`, `read`, `none`). */
  collaboratorPermission?: string | null;
  senderType?: string | null;
  hasUnlinkedFindings?: boolean;
  canAct?: boolean;
}

const COLLABORATOR_PERMISSION_TO_ROLE: Record<string, InstallationRole> = {
  admin: "ADMIN",
  maintain: "ADMIN",
  write: "TRIAGER",
  triage: "VIEWER",
  read: "VIEWER",
  none: "VIEWER",
};

/**
 * Maps a GitHub repository collaborator permission string to a SecureFlow role.
 * Fails closed (`VIEWER`) on unrecognized or missing permission levels.
 */
export function mapCollaboratorPermissionToRole(
  permission: string | null | undefined,
): InstallationRole {
  if (!permission || typeof permission !== "string") return "VIEWER";
  const normalized = permission.trim().toLowerCase();
  return COLLABORATOR_PERMISSION_TO_ROLE[normalized] ?? "VIEWER";
}

function resolveEffectiveCheckRunActor(
  input: Pick<
    BuildCheckRunRequestedActionsInput,
    "actor" | "collaboratorPermission" | "senderType" | "canAct"
  >,
): UserRoleLike | string | null {
  if (input.canAct === false) return null;
  if (input.senderType === "Bot") return null;

  if (input.collaboratorPermission !== undefined && input.collaboratorPermission !== null) {
    const collabRole = mapCollaboratorPermissionToRole(input.collaboratorPermission);
    if (collabRole === "VIEWER") {
      return { role: "VIEWER" };
    }
    if (!input.actor) {
      return { role: collabRole };
    }
    const actorRole = getUserRole(input.actor);
    if (actorRole === "VIEWER") {
      return { role: "VIEWER" };
    }
    return input.actor;
  }

  return input.actor ?? null;
}

/**
 * Builds GitHub Check Run `requested_actions` buttons strictly gated by
 * open findings and the repository permission model (`can` + collaborator access).
 */
export function buildCheckRunRequestedActions(
  input: BuildCheckRunRequestedActionsInput,
): CheckRunRequestedActionItem[] {
  if (!Number.isFinite(input.findingsCount) || input.findingsCount <= 0) {
    return [];
  }

  const effectiveActor = resolveEffectiveCheckRunActor(input);
  if (!effectiveActor) {
    return [];
  }

  const repoScope = input.repositoryId ?? "repository";
  const actions: CheckRunRequestedActionItem[] = [];

  if (can(effectiveActor, repoScope, "findings:dismiss")) {
    actions.push({
      label: "Dismiss findings",
      description: "Dismiss open PR findings",
      identifier: CHECK_RUN_ACTION_IDS.DISMISS_FINDINGS,
    });
  }

  if (
    input.hasUnlinkedFindings !== false &&
    can(effectiveActor, repoScope, "findings:create_issue")
  ) {
    actions.push({
      label: "Create issue",
      description: "Track findings in a GitHub issue",
      identifier: CHECK_RUN_ACTION_IDS.CREATE_ISSUE,
    });
  }

  return actions
    .filter(
      (a) =>
        a.label.length <= MAX_CHECK_ACTION_LABEL_CHARS &&
        a.description.length <= MAX_CHECK_ACTION_DESC_CHARS &&
        a.identifier.length <= MAX_CHECK_ACTION_ID_CHARS,
    )
    .slice(0, MAX_CHECK_RUN_ACTIONS);
}

export interface ParsedCheckRunRequestedAction {
  actionIdentifier: CheckRunActionIdentifier;
  checkRunId: number;
  headSha: string;
  repositoryFullName: string;
  owner: string;
  repo: string;
  prNumber: number | null;
  senderLogin: string;
  senderType: string | null;
  installationId: number | string;
}

/**
 * Validates and extracts a `check_run` `requested_action` webhook payload.
 * Returns null if the event is not a supported SecureFlow `requested_action`.
 */
export function parseCheckRunRequestedActionPayload(
  payload: unknown,
): ParsedCheckRunRequestedAction | null {
  if (!payload || typeof payload !== "object") return null;
  const p = payload as Record<string, any>;
  if (p.action !== "requested_action") return null;

  const rawId =
    typeof p.requested_action?.identifier === "string" ? p.requested_action.identifier.trim() : "";
  if (!TRACKED_CHECK_RUN_ACTIONS.has(rawId)) {
    return null;
  }

  const checkRun = p.check_run;
  if (!checkRun || typeof checkRun !== "object") return null;
  const checkRunId = Number(checkRun.id);
  if (!Number.isFinite(checkRunId) || checkRunId <= 0) return null;

  const firstPr = Array.isArray(checkRun.pull_requests) ? checkRun.pull_requests[0] : null;
  const rawPrNumber = firstPr?.number;
  const prNumber =
    typeof rawPrNumber === "number" && Number.isFinite(rawPrNumber) && rawPrNumber > 0
      ? Math.trunc(rawPrNumber)
      : typeof rawPrNumber === "string" && /^\d+$/.test(rawPrNumber.trim())
        ? parseInt(rawPrNumber.trim(), 10)
        : null;

  const headSha =
    (typeof firstPr?.head?.sha === "string" && firstPr.head.sha.trim()) ||
    (typeof checkRun.head_sha === "string" && checkRun.head_sha.trim()) ||
    "";
  if (!headSha) return null;

  const repo = p.repository;
  const fullName = typeof repo?.full_name === "string" ? repo.full_name.trim() : "";
  const owner =
    (typeof repo?.owner?.login === "string" && repo.owner.login.trim()) ||
    (fullName.includes("/") ? fullName.split("/")[0] : "");
  const repoName =
    (typeof repo?.name === "string" && repo.name.trim()) ||
    (fullName.includes("/") ? fullName.split("/")[1] : "");
  const repositoryFullName = fullName || (owner && repoName ? `${owner}/${repoName}` : "");
  if (!owner || !repoName || !repositoryFullName) return null;

  const senderLogin = typeof p.sender?.login === "string" ? p.sender.login.trim() : "";
  if (!senderLogin) return null;
  const senderType = typeof p.sender?.type === "string" ? p.sender.type.trim() : null;

  const installationId = p.installation?.id;
  if (installationId === undefined || installationId === null || installationId === "") {
    return null;
  }

  return {
    actionIdentifier: rawId as CheckRunActionIdentifier,
    checkRunId,
    headSha,
    repositoryFullName,
    owner,
    repo: repoName,
    prNumber,
    senderLogin,
    senderType,
    installationId,
  };
}

export interface HandleCheckRunRequestedActionParams {
  payload: unknown;
  octokit: any;
  prismaClient: Pick<
    PrismaClient,
    "repository" | "pullRequest" | "scanResult" | "finding" | "findingTriage" | "auditLog" | "user"
  > & {
    idempotencyKey?: {
      findUnique?: (args: any) => Promise<any>;
      create?: (args: any) => Promise<any>;
    };
  };
  deliveryId?: string;
  correlationId?: string;
  log?: {
    info?: (msg: string, meta?: Record<string, unknown>) => void;
    warn?: (msg: string, meta?: Record<string, unknown>) => void;
  };
}

export interface HandleCheckRunRequestedActionResult {
  status: "applied" | "idempotent_replay" | "unauthorized" | "ignored" | "not_found";
  actionIdentifier?: CheckRunActionIdentifier;
  permission?: string;
  dismissedCount?: number;
  issueUrl?: string;
  issueNumber?: number;
  dbRepoId?: string;
  dbPrId?: string;
  reason?: string;
}

function buildActionIdempotencyKey(
  parsed: ParsedCheckRunRequestedAction,
  repositoryId: string,
): { scope: string; key: string } {
  return {
    scope: `check_run_action:${repositoryId}`,
    key: `${parsed.checkRunId}:${parsed.headSha}:${parsed.actionIdentifier}`,
  };
}

async function authorizeSenderForAction(params: {
  parsed: ParsedCheckRunRequestedAction;
  repositoryId: string;
  repoOwnerUserId: string;
  octokit: any;
  db: HandleCheckRunRequestedActionParams["prismaClient"];
}): Promise<{ authorized: boolean; permission: string; actorUserId: string; reason?: string }> {
  const { parsed, repositoryId, repoOwnerUserId, octokit, db } = params;

  const collabCheck = await hasWriteCollaboratorAccess(octokit, {
    owner: parsed.owner,
    repo: parsed.repo,
    username: parsed.senderLogin,
    userType: parsed.senderType,
  });

  if (!collabCheck.authorized) {
    return {
      authorized: false,
      permission: collabCheck.permission,
      actorUserId: repoOwnerUserId,
      reason: `User @${parsed.senderLogin} lacks repository write permission (${collabCheck.permission}).`,
    };
  }

  let matchedUser: UserRoleLike | null = null;
  if (typeof (db as any)?.user?.findFirst === "function") {
    matchedUser = await (db as any).user.findFirst({
      where: {
        OR: [{ githubUsername: parsed.senderLogin }, { name: parsed.senderLogin }],
      },
      select: { id: true, role: true, roles: true, organizationRole: true },
    });
  }

  const requiredPermission =
    parsed.actionIdentifier === CHECK_RUN_ACTION_IDS.DISMISS_FINDINGS
      ? "findings:dismiss"
      : "findings:create_issue";

  const collabRole = mapCollaboratorPermissionToRole(collabCheck.permission);
  const rbacCandidate: UserRoleLike = matchedUser
    ? {
        ...matchedUser,
        organizationRole:
          matchedUser.organizationRole ??
          (getUserRole(matchedUser) === "VIEWER" ? "VIEWER" : undefined),
      }
    : { role: collabRole };

  if (!can(rbacCandidate, repositoryId, requiredPermission)) {
    return {
      authorized: false,
      permission: `${collabCheck.permission}/viewer-role`,
      actorUserId: matchedUser?.id ?? repoOwnerUserId,
      reason: `User @${parsed.senderLogin} does not have "${requiredPermission}" permission under SecureFlow RBAC.`,
    };
  }

  return {
    authorized: true,
    permission: collabCheck.permission,
    actorUserId: matchedUser?.id ?? repoOwnerUserId,
  };
}

function buildUpdatedPrCommentBody(params: {
  existingBody?: string | null;
  commitSha: string;
  actionLine: string;
  remainingOpenCount: number;
}): string {
  const banner = params.actionLine.trim();
  const baseBody = (params.existingBody || "").trim();

  if (baseBody.includes(SECUREFLOW_COMMENT_MARKER)) {
    const cleaned = baseBody.replace(/\n*> \*\*Check Run Action:[\s\S]*?(?=\n\n|$)/g, "").trimEnd();
    const statusLine = `\n\n> **Check Run Action:** ${banner} (Open findings remaining: **${params.remainingOpenCount}**).`;
    if (cleaned.includes(SECUREFLOW_COMMENT_MARKER)) {
      return `${cleaned}${statusLine}`;
    }
  }

  const summary =
    params.remainingOpenCount === 0
      ? `✅ All findings for this scan are now closed.\n\n> **Check Run Action:** ${banner}`
      : `🛡️ **Open findings remaining:** ${params.remainingOpenCount}\n\n> **Check Run Action:** ${banner}`;

  return `${SECUREFLOW_COMMENT_MARKER}\n### SecureFlow Security Update\n\n${summary}\n\n${formatScanMetadata(
    {
      commitSha: params.commitSha,
      scanTime: new Date(),
    },
  )}`;
}

async function syncStickyCommentForAction(params: {
  octokit: any;
  owner: string;
  repo: string;
  prNumber: number | null;
  commitSha: string;
  actionLine: string;
  remainingOpenCount: number;
}): Promise<void> {
  if (!params.prNumber || typeof params.octokit?.rest?.issues?.createComment !== "function") {
    return;
  }

  let existingBody: string | null = null;
  if (typeof params.octokit?.rest?.issues?.listComments === "function") {
    try {
      const res = await params.octokit.rest.issues.listComments({
        owner: params.owner,
        repo: params.repo,
        issue_number: params.prNumber,
        per_page: 50,
      });
      const list = Array.isArray(res) ? res : Array.isArray(res?.data) ? res.data : [];
      const found = list.find(
        (c: { body?: string | null }) =>
          typeof c?.body === "string" && c.body.includes(SECUREFLOW_COMMENT_MARKER),
      );
      if (found?.body) existingBody = found.body;
    } catch {
      // Best-effort lookup
    }
  }

  const nextBody = buildUpdatedPrCommentBody({
    existingBody,
    commitSha: params.commitSha,
    actionLine: params.actionLine,
    remainingOpenCount: params.remainingOpenCount,
  });

  await upsertSecureFlowComment(params.octokit, {
    owner: params.owner,
    repo: params.repo,
    issueNumber: params.prNumber,
    body: nextBody,
  });
}

function formatGroupedIssueBody(params: {
  repositoryFullName: string;
  prNumber: number | null;
  headSha: string;
  senderLogin: string;
  findings: Array<{
    id: string;
    type: string;
    severity: string;
    fileLocation: string;
    lineStart?: number | null;
    lineEnd?: number | null;
    codeSnippet?: string | null;
    explanation?: string | null;
    remediation?: string | null;
    cwe?: string | null;
    tag?: string | null;
    complianceTags?: string[] | null;
    suppressionRuleId?: string | null;
  }>;
}): { title: string; body: string; labels: string[] } {
  if (params.findings.length === 1) {
    const f = params.findings[0]!;
    const template = buildFindingIssueTemplate({
      id: f.id,
      type: f.type,
      severity: f.severity,
      fileLocation: f.fileLocation,
      lineStart: f.lineStart,
      lineEnd: f.lineEnd,
      codeSnippet: f.codeSnippet,
      explanation: f.explanation,
      remediation: f.remediation,
      cwe: f.cwe,
      tag: f.tag,
      complianceTags: f.complianceTags,
      suppressionRuleId: f.suppressionRuleId,
      repositoryFullName: params.repositoryFullName,
      pullRequestNumber: params.prNumber,
      commitSha: params.headSha,
    });
    return { title: template.title, body: template.body, labels: template.labels };
  }

  const highest = params.findings[0]!;
  const title = maskSecrets(
    `[Security] ${params.findings.length} open findings in ${params.repositoryFullName}${params.prNumber ? ` PR #${params.prNumber}` : ""}`,
  );
  const lines: string[] = [
    `Tracked from SecureFlow GitHub Check Run action by \`@${params.senderLogin}\` on commit \`${params.headSha.slice(0, 7)}\`${params.prNumber ? ` (PR #${params.prNumber})` : ""}.`,
    "",
    `## Findings (${params.findings.length})`,
    "",
  ];

  for (const finding of params.findings.slice(0, 20)) {
    const loc = `${finding.fileLocation}${finding.lineStart ? `:${finding.lineStart}` : ""}`;
    const desc = maskFindingText(finding.explanation || finding.type).slice(0, 160);
    lines.push(`- ${severityBadge(finding.severity)} **${finding.type}** (\`${loc}\`): ${desc}`);
    if (finding.remediation) {
      lines.push(`  - Remediation: ${maskFindingText(finding.remediation).slice(0, 180)}`);
    }
  }

  if (params.findings.length > 20) {
    lines.push(`- *...and ${params.findings.length - 20} more finding(s)*`);
  }

  return {
    title,
    body: maskSecrets(lines.join("\n")),
    labels: normalizeIssueLabels(
      highest.severity === "CRITICAL" ? ["security", "secureflow", "critical"] : undefined,
    ),
  };
}

/**
 * Handles GitHub `check_run` `requested_action` events (`dismiss_findings`, `create_issue`):
 *  1. Parses and validates payload.
 *  2. Enforces repository permission model (`write+` collaborator access + SecureFlow RBAC).
 *  3. Enforces per-check-run idempotency (`IdempotencyKey` + DB finding state).
 *  4. Executes dismissal or GitHub issue creation and writes an audit log.
 *  5. Updates Check Run output/conclusion/actions and sticky PR comment.
 */
export async function handleCheckRunRequestedAction(
  params: HandleCheckRunRequestedActionParams,
): Promise<HandleCheckRunRequestedActionResult> {
  const parsed = parseCheckRunRequestedActionPayload(params.payload);
  if (!parsed) {
    return { status: "ignored", reason: "Not a tracked check_run requested_action event" };
  }

  const db = params.prismaClient;
  const repoRecord = await (db.repository as any).findUnique({
    where: { fullName: parsed.repositoryFullName },
    select: { id: true, fullName: true, userId: true },
  });

  if (!repoRecord) {
    return { status: "not_found", reason: `Repository ${parsed.repositoryFullName} not tracked` };
  }

  const authz = await authorizeSenderForAction({
    parsed,
    repositoryId: repoRecord.id,
    repoOwnerUserId: repoRecord.userId,
    octokit: params.octokit,
    db,
  });

  if (!authz.authorized) {
    if (typeof (db.auditLog as any)?.create === "function") {
      await (db.auditLog as any).create({
        data: sanitizeAuditLogInput({
          userId: authz.actorUserId,
          action: "CHECK_RUN_ACTION_DENIED",
          resource: `${repoRecord.fullName}#${parsed.prNumber ?? parsed.checkRunId}`,
          decision: "DENIED",
          metadata: {
            repositoryId: repoRecord.id,
            checkRunId: parsed.checkRunId,
            headSha: parsed.headSha,
            actionIdentifier: parsed.actionIdentifier,
            senderLogin: parsed.senderLogin,
            permission: authz.permission,
            reason: authz.reason,
            deliveryId: params.deliveryId ?? null,
          },
        }),
      });
    }

    return {
      status: "unauthorized",
      actionIdentifier: parsed.actionIdentifier,
      permission: authz.permission,
      reason: authz.reason,
      dbRepoId: repoRecord.id,
    };
  }

  const prRecord =
    parsed.prNumber && typeof (db.pullRequest as any)?.findUnique === "function"
      ? await (db.pullRequest as any).findUnique({
          where: {
            repositoryId_prNumber: {
              repositoryId: repoRecord.id,
              prNumber: parsed.prNumber,
            },
          },
          select: { id: true, prNumber: true },
        })
      : parsed.prNumber && typeof (db.pullRequest as any)?.findFirst === "function"
        ? await (db.pullRequest as any).findFirst({
            where: { repositoryId: repoRecord.id, prNumber: parsed.prNumber },
            select: { id: true, prNumber: true },
          })
        : null;

  const { scope: idempScope, key: idempKey } = buildActionIdempotencyKey(parsed, repoRecord.id);
  if (typeof db.idempotencyKey?.findUnique === "function") {
    const existingIdemp = await db.idempotencyKey.findUnique({
      where: {
        userId_scope_key: {
          userId: repoRecord.id,
          scope: idempScope,
          key: idempKey,
        },
      },
    });
    if (existingIdemp) {
      const saved = (existingIdemp.responseBody ?? {}) as Record<string, unknown>;
      return {
        status: "idempotent_replay",
        actionIdentifier: parsed.actionIdentifier,
        permission: authz.permission,
        ...(typeof saved.dismissedCount === "number"
          ? { dismissedCount: saved.dismissedCount }
          : {}),
        ...(typeof saved.issueUrl === "string" ? { issueUrl: saved.issueUrl } : {}),
        ...(typeof saved.issueNumber === "number" ? { issueNumber: saved.issueNumber } : {}),
        dbRepoId: repoRecord.id,
        ...(prRecord?.id ? { dbPrId: prRecord.id } : {}),
      };
    }
  }

  const latestScan = await (db.scanResult as any).findFirst({
    where: prRecord
      ? { pullRequestId: prRecord.id, headSha: parsed.headSha }
      : { pullRequest: { repositoryId: repoRecord.id }, headSha: parsed.headSha },
    orderBy: { createdAt: "desc" },
    include: {
      findings: {
        orderBy: { createdAt: "asc" },
      },
    },
  });

  if (!latestScan) {
    return {
      status: "not_found",
      actionIdentifier: parsed.actionIdentifier,
      reason: `No persisted scan found for commit ${parsed.headSha}`,
      dbRepoId: repoRecord.id,
      ...(prRecord?.id ? { dbPrId: prRecord.id } : {}),
    };
  }

  const scanFindings = Array.isArray(latestScan.findings) ? latestScan.findings : [];
  const fingerprints = scanFindings
    .map((f: { fingerprint?: string | null }) => f.fingerprint?.trim() || "")
    .filter(Boolean);

  const triageRows =
    fingerprints.length > 0 && typeof (db.findingTriage as any)?.findMany === "function"
      ? await (db.findingTriage as any).findMany({
          where: {
            repositoryId: repoRecord.id,
            fingerprint: { in: fingerprints },
          },
          select: { fingerprint: true, status: true },
        })
      : [];

  const closedTriageStatuses = new Set(["FALSE_POSITIVE", "DISMISSED", "IGNORED", "RESOLVED"]);
  const closedFingerprints = new Set<string>(
    triageRows
      .filter((t: { status?: string }) => closedTriageStatuses.has(String(t.status || "")))
      .map((t: { fingerprint: string }) => t.fingerprint),
  );

  const openFindings = scanFindings.filter(
    (f: { fingerprint?: string | null; isShadow?: boolean }) => {
      if (f.isShadow) return false;
      const fp = f.fingerprint?.trim();
      return !fp || !closedFingerprints.has(fp);
    },
  );

  if (parsed.actionIdentifier === CHECK_RUN_ACTION_IDS.DISMISS_FINDINGS) {
    const actionable = openFindings.filter(
      (f: { fingerprint?: string | null }) =>
        typeof f.fingerprint === "string" && f.fingerprint.trim().length > 0,
    );

    if (actionable.length === 0) {
      return {
        status: "idempotent_replay",
        actionIdentifier: parsed.actionIdentifier,
        permission: authz.permission,
        dismissedCount: 0,
        dbRepoId: repoRecord.id,
        ...(prRecord?.id ? { dbPrId: prRecord.id } : {}),
      };
    }

    const now = new Date();
    const note = `Dismissed via GitHub Check Run action by @${parsed.senderLogin}`;
    for (const f of actionable) {
      await (db.findingTriage as any).upsert({
        where: {
          repositoryId_fingerprint: {
            repositoryId: repoRecord.id,
            fingerprint: f.fingerprint,
          },
        },
        update: {
          status: "FALSE_POSITIVE",
          dismissalReason: "FALSE_POSITIVE",
          dismissedAt: now,
          dismissedById: authz.actorUserId,
          resolvedById: authz.actorUserId,
          note,
        },
        create: {
          repositoryId: repoRecord.id,
          fingerprint: f.fingerprint,
          status: "FALSE_POSITIVE",
          dismissalReason: "FALSE_POSITIVE",
          dismissedAt: now,
          dismissedById: authz.actorUserId,
          resolvedById: authz.actorUserId,
          note,
        },
      });
    }

    if (typeof (db.auditLog as any)?.create === "function") {
      await (db.auditLog as any).create({
        data: sanitizeAuditLogInput({
          userId: authz.actorUserId,
          action: "CHECK_RUN_ACTION_DISMISS_FINDINGS",
          resource: `${repoRecord.fullName}#${parsed.prNumber ?? parsed.checkRunId}`,
          decision: "DISMISSED",
          metadata: {
            repositoryId: repoRecord.id,
            pullRequestId: prRecord?.id ?? null,
            scanResultId: latestScan.id,
            checkRunId: parsed.checkRunId,
            headSha: parsed.headSha,
            senderLogin: parsed.senderLogin,
            permission: authz.permission,
            dismissedCount: actionable.length,
            fingerprints: actionable.map((f: { fingerprint: string }) => f.fingerprint),
            deliveryId: params.deliveryId ?? null,
          },
        }),
      });
    }

    const built = buildScanCheckRunOutput({
      decision: "PASS",
      findingsCount: 0,
      fileCount: Math.max(
        1,
        new Set(scanFindings.map((f: { fileLocation: string }) => f.fileLocation)).size,
      ),
      findings: [],
      notice: `✅ ${actionable.length} finding(s) dismissed as false positive by @${parsed.senderLogin} via Check Run action.`,
      scanResultId: latestScan.id,
      pullRequestId: prRecord?.id ?? null,
      repositoryId: repoRecord.id,
    });

    if (typeof params.octokit?.rest?.checks?.update === "function") {
      await params.octokit.rest.checks.update({
        owner: parsed.owner,
        repo: parsed.repo,
        check_run_id: parsed.checkRunId,
        name: SCAN_CHECK_NAME,
        head_sha: parsed.headSha,
        status: "completed",
        conclusion: built.conclusion,
        ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
        output: {
          title: built.title,
          summary: built.summary,
        },
        actions: [],
      });
    }

    await syncStickyCommentForAction({
      octokit: params.octokit,
      owner: parsed.owner,
      repo: parsed.repo,
      prNumber: parsed.prNumber,
      commitSha: parsed.headSha,
      actionLine: `@${parsed.senderLogin} dismissed ${actionable.length} finding(s) via Check Run action`,
      remainingOpenCount: 0,
    });

    if (typeof db.idempotencyKey?.create === "function") {
      await db.idempotencyKey
        .create({
          data: {
            userId: repoRecord.id,
            scope: idempScope,
            key: idempKey,
            requestHash: `${parsed.checkRunId}:${parsed.actionIdentifier}`,
            statusCode: 200,
            responseBody: { dismissedCount: actionable.length },
            expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
          },
        })
        .catch(() => {});
    }

    return {
      status: "applied",
      actionIdentifier: parsed.actionIdentifier,
      permission: authz.permission,
      dismissedCount: actionable.length,
      dbRepoId: repoRecord.id,
      ...(prRecord?.id ? { dbPrId: prRecord.id } : {}),
    };
  }

  // CHECK_RUN_ACTION_IDS.CREATE_ISSUE
  const unlinkedOpen = openFindings.filter(
    (f: { issueUrl?: string | null }) => !f.issueUrl || !String(f.issueUrl).trim(),
  );
  const existingIssueUrl = scanFindings.find(
    (f: { issueUrl?: string | null }) =>
      typeof f.issueUrl === "string" && f.issueUrl.trim().length > 0,
  )?.issueUrl;

  if (unlinkedOpen.length === 0) {
    return {
      status: "idempotent_replay",
      actionIdentifier: parsed.actionIdentifier,
      permission: authz.permission,
      ...(existingIssueUrl ? { issueUrl: existingIssueUrl } : {}),
      dbRepoId: repoRecord.id,
      ...(prRecord?.id ? { dbPrId: prRecord.id } : {}),
    };
  }

  const issueTemplate = formatGroupedIssueBody({
    repositoryFullName: repoRecord.fullName,
    prNumber: parsed.prNumber,
    headSha: parsed.headSha,
    senderLogin: parsed.senderLogin,
    findings: unlinkedOpen,
  });

  const createdIssue = await createGitHubIssue(
    {
      owner: parsed.owner,
      repo: parsed.repo,
      title: issueTemplate.title,
      body: issueTemplate.body,
      labels: issueTemplate.labels,
    },
    { octokitClient: params.octokit },
  );

  for (const finding of unlinkedOpen) {
    await (db.finding as any).update({
      where: { id: finding.id },
      data: { issueUrl: createdIssue.url },
    });
  }

  if (typeof (db.auditLog as any)?.create === "function") {
    await (db.auditLog as any).create({
      data: sanitizeAuditLogInput({
        userId: authz.actorUserId,
        action: "CHECK_RUN_ACTION_CREATE_ISSUE",
        resource: `${repoRecord.fullName}#${parsed.prNumber ?? parsed.checkRunId}`,
        decision: "CREATED",
        metadata: {
          repositoryId: repoRecord.id,
          pullRequestId: prRecord?.id ?? null,
          scanResultId: latestScan.id,
          checkRunId: parsed.checkRunId,
          headSha: parsed.headSha,
          senderLogin: parsed.senderLogin,
          permission: authz.permission,
          issueUrl: createdIssue.url,
          issueNumber: createdIssue.number,
          findingIds: unlinkedOpen.map((f: { id: string }) => f.id),
          deliveryId: params.deliveryId ?? null,
        },
      }),
    });
  }

  const remainingDecision = openFindings.some((f: { severity?: string }) => {
    const s = String(f.severity || "").toUpperCase();
    return s === "CRITICAL" || s === "HIGH";
  })
    ? "BLOCKED"
    : "REVIEW REQUIRED";

  const built = buildScanCheckRunOutput({
    decision: remainingDecision,
    findingsCount: openFindings.length,
    fileCount: Math.max(
      1,
      new Set(scanFindings.map((f: { fileLocation: string }) => f.fileLocation)).size,
    ),
    findings: openFindings,
    notice: `📌 Tracking issue #${createdIssue.number} created by @${parsed.senderLogin}: ${createdIssue.url}`,
    scanResultId: latestScan.id,
    pullRequestId: prRecord?.id ?? null,
    repositoryId: repoRecord.id,
  });

  const remainingActions = buildCheckRunRequestedActions({
    findingsCount: openFindings.length,
    repositoryId: repoRecord.id,
    collaboratorPermission: authz.permission,
    senderType: parsed.senderType,
    hasUnlinkedFindings: false,
  });

  if (typeof params.octokit?.rest?.checks?.update === "function") {
    await params.octokit.rest.checks.update({
      owner: parsed.owner,
      repo: parsed.repo,
      check_run_id: parsed.checkRunId,
      name: SCAN_CHECK_NAME,
      head_sha: parsed.headSha,
      status: "completed",
      conclusion: built.conclusion,
      ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
      output: {
        title: built.title,
        summary: built.summary,
      },
      actions: remainingActions,
    });
  }

  await syncStickyCommentForAction({
    octokit: params.octokit,
    owner: parsed.owner,
    repo: parsed.repo,
    prNumber: parsed.prNumber,
    commitSha: parsed.headSha,
    actionLine: `@${parsed.senderLogin} created tracking issue [#${createdIssue.number}](${createdIssue.url}) for ${unlinkedOpen.length} finding(s)`,
    remainingOpenCount: openFindings.length,
  });

  if (typeof db.idempotencyKey?.create === "function") {
    await db.idempotencyKey
      .create({
        data: {
          userId: repoRecord.id,
          scope: idempScope,
          key: idempKey,
          requestHash: `${parsed.checkRunId}:${parsed.actionIdentifier}`,
          statusCode: 201,
          responseBody: {
            issueUrl: createdIssue.url,
            issueNumber: createdIssue.number,
          },
          expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
        },
      })
      .catch(() => {});
  }

  return {
    status: "applied",
    actionIdentifier: parsed.actionIdentifier,
    permission: authz.permission,
    issueUrl: createdIssue.url,
    issueNumber: createdIssue.number,
    dbRepoId: repoRecord.id,
    ...(prRecord?.id ? { dbPrId: prRecord.id } : {}),
  };
}
