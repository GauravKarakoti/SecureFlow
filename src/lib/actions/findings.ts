"use server";

import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { getUserTriage, triageKey } from "@/lib/triage/queries";
import {
  buildFindingsOrderBy,
  buildFindingsWhere,
  buildFindingsWhereContext,
  normalizeFindingsQuery,
  planSeverityPage,
  requiresSeverityPlan,
  resolvePage,
  totalPagesFor,
  type FindingStatus,
  type FindingsQuery,
} from "@/lib/findings/query";
import { parseStoredSeverity, type StoredSeverity } from "@/lib/severity";
import { DEFAULT_CONFIDENCE, normalizeConfidence, type ConfidenceLevel } from "@/lib/confidence";

import {
  buildKeysetCursorWhere,
  buildKeysetOrderBy,
  decodeCursor,
  encodeCursor,
  EXACT_COUNT_LIMIT,
  sliceCursorPage,
  type CursorDirection,
} from "@/lib/pagination/cursor";
import { hasActiveFilters } from "@/lib/findings/query";
import { findingAgeDays, isFindingOverdue, AGE_TARGETS } from "@/lib/findings/age";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import { extractPresetFromComplianceTags } from "@/lib/policies/presets";
import { decryptFinding } from "@/lib/security/finding-encryption";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { getRotationState, type RotationState } from "@/lib/findings/secret-rotation";
import { OWASP_CATEGORY_IDS, resolveFindingCategories, resolveOwaspCategory } from "@/lib/owasp";
import { resolveGroupRepositoryScope } from "@/lib/repositories/groups";
import {
  resolveFindingRiskAssessment,
  type RiskSignalContribution,
} from "@/lib/scanner/finding-risk-score";

/**
 * Server actions for the Security Findings dashboard (#561).
 *
 * Thin on purpose: everything decidable without a database lives in
 * `src/lib/findings/query.ts` and is unit tested there. A `"use server"` module
 * may only export async functions, so the pure helpers could not live here even
 * if we wanted them to.
 *
 * Shapes mirror `src/lib/actions/audit.ts`, which already solved pagination and
 * filtering for the audit log.
 */

async function requireUser(): Promise<string> {
  const session = await auth();

  if (!session?.user?.id) {
    throw new Error("Unauthorized");
  }

  return session.user.id;
}

export interface FindingRow {
  id: string;
  type: string;
  severity: string;
  /** Contextual 0–100 risk score and contributing signals (#3265). */
  riskScore?: number;
  riskSignals?: RiskSignalContribution[];
  confidence?: ConfidenceLevel;
  confidenceReason?: string | null;
  fileLocation: string;
  lineStart: number | null;
  lineEnd: number | null;
  codeSnippet: string | null;
  explanation: string | null;
  remediation: string | null;
  promptInjectionSuspected: boolean;
  fingerprint: string;
  createdAt: Date;
  repositoryId: string;
  repositoryFullName: string;
  repositoryIsPrivate?: boolean;
  pullRequestNumber: number;
  triageStatus: FindingStatus;
  triageNote: string | null;
  triageReason: string | null;
  triageExpiresAt?: Date | null;
  resolvedAt?: Date | null;
  resolvedCommitSha?: string | null;
  firstSeenCommitSha?: string | null;
  lastSeenCommitSha?: string | null;
  firstSeenAt?: Date | null;
  lastSeenAt?: Date | null;
  /** Set once a person confirmed the secret was rotated (#2466). */
  rotationConfirmedAt?: Date | null;
  /** True when originated from a shadow-mode policy (#3201). */
  isShadow?: boolean;
  shadowPolicyId?: string | null;
  shadowPolicyName?: string | null;
  rotationConfirmedById?: string | null;
  rotationNote?: string | null;
  /** `pending` for a resolved secret with no confirmation, `confirmed` after one (#2466). */
  rotationState?: RotationState;
  assigneeId?: string | null;
  assignee?: {
    id: string;
    name: string | null;
    email: string | null;
    codename: string | null;
    image: string | null;
  } | null;
  /** Detected programming language / file format for the finding location. */
  language?: string;
  /** Age of the finding in whole days (from createdAt). */
  ageDays: number | null;
  /** True when the finding has exceeded the configurable target age for its severity. */
  isOverdue: boolean;
  /** Number of reviewer discussion notes on this finding (#1920). */
  noteCount: number;
  /** Linked GitHub issue URL created from this finding (#1987). */
  issueUrl?: string | null;
  /** Finding tag, e.g. BASELINE (#2011) or POST_MERGE (#2167). */
  tag?: string | null;
  /** Finding origin (`PR`, `BASELINE`, `POST_MERGE`) (#2404). */
  source?: string | null;
  /** True when finding belongs to a default branch baseline scan (#2011). */
  isBaseline?: boolean;
  /** True when finding belongs to a post-merge default branch push scan (#2167). */
  isPostMerge?: boolean;
  /** Common Weakness Enumeration ID (e.g. CWE-798, CWE-89) (#2008). */
  cwe?: string | null;
  /** OWASP Top 10 category ID (e.g. A03:2021) (#2655). */
  owaspCategory?: string | null;
  /** Framework policy preset ID if attributed to a framework preset (#2166). */
  presetId?: string | null;
  /** Framework policy preset name if attributed to a framework preset (#2166). */
  presetName?: string | null;
  /** Compliance and preset tags stored on the finding. */
  complianceTags?: string[];
}

export interface FindingsStats {
  criticalSecrets: number;
  vulnerabilities: number;
  misconfigs: number;
  /** Everything outside the three named buckets, so the tiles always sum. */
  other: number;
}

export interface UserFindingsResult {
  findings: FindingRow[];
  total: number;
  totalIsApproximate?: boolean;
  page: number;
  pageSize: number;
  totalPages: number;
  nextCursor?: string | null;
  prevCursor?: string | null;
  hasNextPage?: boolean;
  hasPreviousPage?: boolean;
}

export interface FindingFilterOptions {
  severities: string[];
  types: string[];
  repositories: Array<{ id: string; fullName: string }>;
  categories?: string[];
  groups?: Array<{ id: string; name: string; repositoryCount: number }>;
}

/** Types counted by each stat tile. Unchanged from the previous inline query. */
/**
 * The tile buckets.
 *
 * `Finding.type` is a Prisma enum (`FindingType`), so these are the exact
 * values the column can hold and an exact match is correct. This branch was cut
 * before that migration and carried free-text lists ("Hardcoded Secret",
 * "Logic Flaw", ...) inherited from when the column was an unconstrained
 * String; against the enum those match nothing at all and every tile would read
 * zero. Kept aligned with `page.tsx` on main, which counts the same way.
 *
 * `OTHER` is the complement rather than a list, so the four tiles always sum to
 * the number of findings even if a new member is added to the enum.
 */
const SECRET_TYPES = ["SECRET"];
const VULNERABILITY_TYPES = ["VULNERABILITY"];
const MISCONFIG_TYPES = ["MISCONFIG"];
const CATEGORISED_TYPES = [...SECRET_TYPES, ...VULNERABILITY_TYPES, ...MISCONFIG_TYPES];

/**
 * One page of findings, plus the stat tiles for the same filter.
 *
 * The tiles and the list are counted from the same `buildFindingsWhere` call so
 * they cannot disagree — previously the tiles applied the dismissal filter and
 * the list did not, which is what made a fully-triaged repository show
 * `0 / 0 / 0` above fifty dismissed rows.
 */
export async function getUserFindings(
  query: FindingsQuery = {},
): Promise<UserFindingsResult & { stats: FindingsStats }> {
  const userId = await requireUser();
  const baseNormalized = normalizeFindingsQuery(query);
  const groupScope = baseNormalized.groupId
    ? await resolveGroupRepositoryScope(userId, baseNormalized.groupId)
    : null;
  const normalized =
    baseNormalized.groupId && !baseNormalized.groupRepositoryIds
      ? {
          ...baseNormalized,
          groupRepositoryIds: groupScope ? groupScope.repositoryIds : [],
        }
      : baseNormalized;

  const triage = await getUserTriage(userId);
  const { byKey } = triage;
  const context = buildFindingsWhereContext(userId, triage);

  if (normalized.assignee === "me") {
    const assignedRepoIds = new Set<string>();
    for (const [key, entry] of byKey) {
      if (entry.assigneeId === userId) {
        const repoId = key.slice(0, key.indexOf(":"));
        if (repoId) assignedRepoIds.add(repoId);
      }
    }
    if (assignedRepoIds.size > 0 && typeof prisma.repository?.findMany === "function") {
      try {
        const ownedRepos = await prisma.repository.findMany({
          where: { userId },
          select: { id: true },
        });
        const ownedSet = new Set(ownedRepos.map((r: { id: string }) => r.id));
        const hasAssignedForeignRepo = Array.from(assignedRepoIds).some((id) => !ownedSet.has(id));
        if (hasAssignedForeignRepo) {
          context.accessibleRepositoryIds = Array.from(
            new Set([...ownedSet, ...assignedRepoIds]),
          ) as string[];
        }
      } catch {
        // Ignore in partial test mocks
      }
    }
  }

  const listWhere = buildFindingsWhere(context, normalized);
  const statWhere = buildFindingsWhere(context, normalized, { includeDismissed: false });

  const estimateListTotal = async (): Promise<{ total: number; isApproximate: boolean }> => {
    if (
      !hasActiveFilters(normalized) &&
      typeof (prisma as { $queryRaw?: unknown }).$queryRaw === "function"
    ) {
      try {
        const estRows = await (
          prisma as {
            $queryRaw: (q: TemplateStringsArray) => Promise<Array<{ est?: bigint | number }>>;
          }
        ).$queryRaw`SELECT reltuples::bigint AS est FROM pg_class WHERE relname = 'Finding'`;
        const est = Number(estRows?.[0]?.est ?? 0);
        if (Number.isFinite(est) && est > EXACT_COUNT_LIMIT) {
          return { total: est, isApproximate: true };
        }
      } catch {
        // Fallback cleanly to exact count
      }
    }
    const exact = await prisma.finding.count({ where: listWhere });
    return { total: exact, isApproximate: exact > EXACT_COUNT_LIMIT };
  };

  const [countInfo, criticalSecrets, vulnerabilities, misconfigs, other] = await Promise.all([
    estimateListTotal(),
    prisma.finding.count({
      where: { ...statWhere, type: { in: SECRET_TYPES }, severity: "CRITICAL" },
    }),
    prisma.finding.count({ where: { ...statWhere, type: { in: VULNERABILITY_TYPES } } }),
    prisma.finding.count({ where: { ...statWhere, type: { in: MISCONFIG_TYPES } } }),
    prisma.finding.count({ where: { ...statWhere, type: { notIn: CATEGORISED_TYPES } } }),
  ]);

  const total = countInfo.total;
  const totalIsApproximate = countInfo.isApproximate;

  const page = resolvePage(normalized.page, total, normalized.pageSize);

  const include = {
    scanResult: {
      include: {
        pullRequest: {
          include: { repository: { select: { id: true, fullName: true, isPrivate: true } } },
        },
      },
    },
    _count: {
      select: { notes: true },
    },
  } as const;

  let rows: any[];
  let nextCursor: string | null = null;
  let prevCursor: string | null = null;
  let hasNextPage = false;
  let hasPreviousPage = false;

  const supportsKeyset = normalized.sort === "newest" || normalized.sort === "oldest";
  const sortOrder = normalized.sort === "oldest" ? "asc" : "desc";
  const direction: CursorDirection = normalized.cursorDir === "prev" ? "prev" : "next";

  if (normalized.cursor && supportsKeyset) {
    const decodedCursor = decodeCursor(normalized.cursor);
    const cursorWhere = buildKeysetCursorWhere(decodedCursor, {
      field: "createdAt",
      direction,
      sortOrder,
    });
    const effectiveWhere = { ...listWhere, ...cursorWhere };

    const rawRows = await prisma.finding.findMany({
      where: effectiveWhere,
      orderBy: buildKeysetOrderBy("createdAt", sortOrder, direction),
      take: normalized.pageSize + 1,
      include,
    });

    const sliced = sliceCursorPage(rawRows, {
      pageSize: normalized.pageSize,
      direction,
      hasCursor: Boolean(decodedCursor),
    });
    rows = sliced.items;
    nextCursor = sliced.nextCursor;
    prevCursor = sliced.prevCursor;
    hasNextPage = sliced.hasNextPage;
    hasPreviousPage = sliced.hasPreviousPage;
  } else if (requiresSeverityPlan(normalized.sort)) {
    // `orderBy: { severity: 'asc' }` sorts by the enum's declaration order,
    // which is not the severity order the UI means, and reversing it does not
    // help either. The column has five values, so the page is planned as a
    // bounded walk over the buckets instead — see planSeverityPage. Each slice
    // is an ordinary indexed skip/take, and at most five of them span one page.
    const grouped = await prisma.finding.groupBy({
      by: ["severity"],
      where: listWhere,
      _count: { _all: true },
    });

    // Keyed through `parseStoredSeverity` rather than by upper-casing the raw
    // column value, so the keys are guaranteed to be the same five buckets
    // `planSeverityPage` walks. A row the parser cannot place is left out of the
    // plan rather than creating a bucket nothing will ever read (#686).
    const counts: Partial<Record<StoredSeverity, number>> = {};
    for (const row of grouped as Array<{ severity: string; _count: { _all: number } }>) {
      const bucket = parseStoredSeverity(row.severity);
      if (!bucket) continue;
      counts[bucket] = (counts[bucket] ?? 0) + row._count._all;
    }

    const slices = planSeverityPage(counts, page, normalized.pageSize);

    const buckets = await Promise.all(
      slices.map((slice) =>
        prisma.finding.findMany({
          where: { ...listWhere, severity: slice.severity },
          orderBy: [{ createdAt: "desc" }, { id: "desc" }],
          skip: slice.skip,
          take: slice.take,
          include,
        }),
      ),
    );

    rows = buckets.flat();
    hasNextPage = rows.length > 0 && (page - 1) * normalized.pageSize + rows.length < total;
    hasPreviousPage = page > 1;
    if (hasNextPage) {
      nextCursor = encodeCursor(rows[rows.length - 1]);
    }
    if (hasPreviousPage && rows.length > 0) {
      prevCursor = encodeCursor(rows[0]);
    }
  } else {
    rows = await prisma.finding.findMany({
      where: listWhere,
      orderBy: buildFindingsOrderBy(normalized.sort),
      skip: (page - 1) * normalized.pageSize,
      take: normalized.pageSize,
      include,
    });
    hasNextPage = rows.length > 0 && (page - 1) * normalized.pageSize + rows.length < total;
    hasPreviousPage = page > 1;
    if (hasNextPage) {
      nextCursor = encodeCursor(rows[rows.length - 1]);
    }
    if (hasPreviousPage && rows.length > 0) {
      prevCursor = encodeCursor(rows[0]);
    }
  }

  const findings: FindingRow[] = rows.map((rawFinding: any) => {
    const finding = decryptFinding(rawFinding);
    const pullRequest = finding.scanResult.pullRequest;
    const repositoryId = pullRequest.repositoryId;
    const triage = byKey.get(triageKey(repositoryId, finding.fingerprint));

    const triageStatus = (triage?.status as FindingStatus) ?? "OPEN";
    return {
      id: finding.id,
      type: finding.type,
      severity: finding.severity,
      confidence: normalizeConfidence(finding.confidence, DEFAULT_CONFIDENCE),
      confidenceReason: finding.confidenceReason ?? null,
      fileLocation: finding.fileLocation,
      language: detectFileLanguage(finding.fileLocation).language,
      lineStart: finding.lineStart ?? null,
      lineEnd: finding.lineEnd ?? null,
      codeSnippet: finding.codeSnippet ? maskFindingText(finding.codeSnippet) : null,
      explanation: finding.explanation ? maskFindingText(finding.explanation) : null,
      remediation: finding.remediation ? maskFindingText(finding.remediation) : null,
      promptInjectionSuspected: Boolean(finding.promptInjectionSuspected),
      fingerprint: finding.fingerprint,
      createdAt: finding.createdAt,
      repositoryId,
      repositoryFullName: pullRequest.repository?.fullName ?? "",
      repositoryIsPrivate: Boolean(pullRequest.repository?.isPrivate),
      pullRequestNumber: pullRequest.prNumber,
      triageStatus,
      triageNote: triage?.note ? maskFindingText(triage.note) : null,
      triageReason: triage?.dismissalReason ?? null,
      triageExpiresAt: triage?.expiresAt ?? null,
      resolvedAt: triage?.resolvedAt ?? null,
      resolvedCommitSha: triage?.resolvedCommitSha ?? null,
      firstSeenCommitSha: triage?.firstSeenCommitSha ?? null,
      lastSeenCommitSha: triage?.lastSeenCommitSha ?? null,
      firstSeenAt: triage?.firstSeenAt ?? null,
      lastSeenAt: triage?.lastSeenAt ?? null,
      rotationConfirmedAt: triage?.rotationConfirmedAt ?? null,
      rotationConfirmedById: triage?.rotationConfirmedById ?? null,
      rotationNote: triage?.rotationNote ? maskFindingText(triage.rotationNote) : null,
      rotationState: getRotationState({
        type: finding.type,
        status: triageStatus,
        rotationConfirmedAt: triage?.rotationConfirmedAt,
      }),
      assigneeId: triage?.assigneeId ?? null,
      assignee: triage?.assignee ?? null,
      ageDays: findingAgeDays(finding.createdAt),
      isOverdue: isFindingOverdue(finding.severity, finding.createdAt, triageStatus, AGE_TARGETS),
      noteCount: finding._count?.notes ?? 0,
      issueUrl: finding.issueUrl ?? null,
      tag: finding.tag ?? (finding.isBaseline ? "BASELINE" : null),
      source:
        finding.source ??
        (finding.isBaseline || finding.tag === "BASELINE"
          ? "BASELINE"
          : finding.tag === "POST_MERGE"
            ? "POST_MERGE"
            : "PR"),
      isBaseline: Boolean(
        finding.isBaseline || finding.tag === "BASELINE" || finding.source === "BASELINE",
      ),
      isPostMerge: finding.tag === "POST_MERGE" || finding.source === "POST_MERGE",
      ...(finding.isShadow
        ? {
            isShadow: true,
            ...(finding.shadowPolicyId ? { shadowPolicyId: finding.shadowPolicyId } : {}),
            ...(finding.shadowPolicyName ? { shadowPolicyName: finding.shadowPolicyName } : {}),
          }
        : {}),
      ...resolveFindingCategories({
        cwe: finding.cwe,
        owaspCategory: finding.owaspCategory,
        type: finding.type,
        explanation: finding.explanation,
        codeSnippet: finding.codeSnippet,
        fileLocation: finding.fileLocation,
        complianceTags: finding.complianceTags,
      }),
      complianceTags: Array.isArray(finding.complianceTags) ? finding.complianceTags : [],
      ...(() => {
        const preset = extractPresetFromComplianceTags(finding.complianceTags);
        return {
          presetId: preset?.presetId ?? null,
          presetName: preset?.presetName ?? null,
        };
      })(),
      ...(() => {
        const risk = resolveFindingRiskAssessment({
          type: finding.type,
          severity: finding.severity,
          fileLocation: finding.fileLocation,
          lineStart: finding.lineStart,
          codeSnippet: finding.codeSnippet,
          explanation: finding.explanation,
          complianceTags: finding.complianceTags,
          isShadow: finding.isShadow,
        });
        return {
          riskScore: risk.score,
          riskSignals: risk.signals,
        };
      })(),
    };
  });

  return {
    findings,
    total,
    totalIsApproximate,
    page,
    pageSize: normalized.pageSize,
    totalPages: totalPagesFor(total, normalized.pageSize),
    nextCursor,
    prevCursor,
    hasNextPage,
    hasPreviousPage,
    stats: { criticalSecrets, vulnerabilities, misconfigs, other },
  };
}

/**
 * The severities, types and repositories actually present in this user's data.
 *
 * Built from the data rather than from a static list so the dropdowns never
 * offer a filter that would return nothing — the same reasoning as
 * `getUserAuditLogFilters`.
 */
export async function getUserFindingFilters(): Promise<FindingFilterOptions> {
  const userId = await requireUser();
  const ownedByUser = {
    scanResult: { pullRequest: { repository: { userId } } },
  };

  const [severityRows, typeRows, repositories, categoryRows, groupRows] = await Promise.all([
    prisma.finding.findMany({
      where: ownedByUser,
      distinct: ["severity"],
      select: { severity: true },
    }),
    prisma.finding.findMany({
      where: ownedByUser,
      distinct: ["type"],
      select: { type: true },
      orderBy: { type: "asc" },
    }),
    prisma.repository.findMany({
      where: { userId },
      select: { id: true, fullName: true },
      orderBy: { fullName: "asc" },
    }),
    prisma.finding.findMany({
      where: {
        ...ownedByUser,
        OR: [{ cwe: { not: null } }, { owaspCategory: { not: null } }],
      },
      distinct: ["cwe", "owaspCategory"],
      select: { cwe: true, owaspCategory: true },
    }),
    typeof (prisma as any)?.repositoryGroup?.findMany === "function"
      ? (prisma as any).repositoryGroup.findMany({
          where: { userId },
          select: {
            id: true,
            name: true,
            _count: { select: { members: true } },
          },
          orderBy: { name: "asc" },
        })
      : Promise.resolve([]),
  ]);

  const safeSeverityRows = Array.isArray(severityRows) ? severityRows : [];
  const safeTypeRows = Array.isArray(typeRows) ? typeRows : [];
  const safeRepositories = Array.isArray(repositories) ? repositories : [];
  const safeCategoryRows = Array.isArray(categoryRows) ? categoryRows : [];

  const owaspSet = new Set<string>();
  const cweSet = new Set<string>();
  for (const row of safeCategoryRows as Array<{
    cwe?: string | null;
    owaspCategory?: string | null;
  }>) {
    if (!row) continue;
    if (row.owaspCategory) owaspSet.add(row.owaspCategory);
    if (row.cwe) cweSet.add(row.cwe);
    const derivedOwasp = resolveOwaspCategory({ owaspCategory: row.owaspCategory, cwe: row.cwe });
    if (derivedOwasp) owaspSet.add(derivedOwasp);
  }

  return {
    severities: safeSeverityRows.map((row: { severity: string }) => row.severity),
    types: safeTypeRows.map((row: { type: string }) => row.type),
    repositories: safeRepositories.map((repo: { id: string; fullName: string }) => ({
      id: repo.id,
      fullName: repo.fullName,
    })),
    groups: (Array.isArray(groupRows) ? groupRows : []).map((g: any) => ({
      id: g.id,
      name: g.name,
      repositoryCount: typeof g._count?.members === "number" ? g._count.members : 0,
    })),
    categories: [
      ...OWASP_CATEGORY_IDS.filter((id) => owaspSet.has(id)),
      ...Array.from(cweSet).sort((a, b) => Number(a.slice(4)) - Number(b.slice(4))),
    ],
  };
}
