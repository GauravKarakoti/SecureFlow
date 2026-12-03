import prisma from "@/lib/prisma";

export const SCAN_HISTORY_STATUSES = [
  "RUNNING",
  "COMPLETED",
  "PARTIAL",
  "SKIPPED",
  "FAILED",
] as const;

export type ScanHistoryStatus = (typeof SCAN_HISTORY_STATUSES)[number];

export interface ScanTokenUsageInput {
  promptTokens?: number | null;
  completionTokens?: number | null;
  totalTokens?: number | null;
}

export interface ScanSkippedFileEntry {
  filename: string;
  reason: string;
}

export interface RecordScanHistoryInput {
  userId?: string | null;
  repositoryId?: string | null;
  repositoryFullName: string;
  pullRequestId?: string | null;
  prNumber?: number | null;
  headSha?: string | null;
  scanResultId?: string | null;
  deliveryId?: string | null;
  correlationId?: string | null;
  eventType?: string;
  status: ScanHistoryStatus;
  startedAt?: Date | string;
  finishedAt?: Date | string | null;
  filesScanned?: number;
  filesSkipped?: number;
  skippedDetails?: ScanSkippedFileEntry[] | null;
  model?: string | null;
  tokenUsage?: ScanTokenUsageInput | null;
  findingsCount?: number;
  policyDecision?: string | null;
  errorMessage?: string | null;
}

export interface ScanHistoryRow {
  id: string;
  userId: string | null;
  repositoryId: string | null;
  repositoryFullName: string;
  pullRequestId: string | null;
  prNumber: number | null;
  headSha: string | null;
  scanResultId: string | null;
  deliveryId: string | null;
  correlationId: string | null;
  eventType: string;
  status: ScanHistoryStatus;
  startedAt: Date;
  finishedAt: Date | null;
  durationMs: number | null;
  filesScanned: number;
  filesSkipped: number;
  skippedDetails: ScanSkippedFileEntry[];
  model: string | null;
  promptTokens: number | null;
  completionTokens: number | null;
  totalTokens: number | null;
  findingsCount: number;
  policyDecision: string | null;
  errorMessage: string | null;
  createdAt: Date;
}

export interface ScanHistoryDbClient {
  scanHistory?: {
    create: (args: any) => Promise<any>;
    update: (args: any) => Promise<any>;
    findMany: (args: any) => Promise<any[]>;
    findFirst: (args: any) => Promise<any>;
    count: (args: any) => Promise<number>;
  };
  repository?: {
    findMany: (args: any) => Promise<any[]>;
  };
}

export function normalizeScanHistoryStatus(value: unknown): ScanHistoryStatus | null {
  if (typeof value !== "string") return null;
  const upper = value.trim().toUpperCase();
  if ((SCAN_HISTORY_STATUSES as readonly string[]).includes(upper)) {
    return upper as ScanHistoryStatus;
  }
  return null;
}

/**
 * Normalizes optional LLM token counts. Returns nulls cleanly when a provider
 * omits usage metrics or reports zero tokens (e.g. cached or deterministic runs).
 */
export function normalizeOptionalTokenUsage(usage?: ScanTokenUsageInput | null): {
  promptTokens: number | null;
  completionTokens: number | null;
  totalTokens: number | null;
} {
  if (!usage || typeof usage !== "object") {
    return { promptTokens: null, completionTokens: null, totalTokens: null };
  }
  const prompt =
    typeof usage.promptTokens === "number" &&
    Number.isFinite(usage.promptTokens) &&
    usage.promptTokens > 0
      ? Math.trunc(usage.promptTokens)
      : null;
  const completion =
    typeof usage.completionTokens === "number" &&
    Number.isFinite(usage.completionTokens) &&
    usage.completionTokens > 0
      ? Math.trunc(usage.completionTokens)
      : null;
  const total =
    typeof usage.totalTokens === "number" &&
    Number.isFinite(usage.totalTokens) &&
    usage.totalTokens > 0
      ? Math.trunc(usage.totalTokens)
      : prompt !== null || completion !== null
        ? (prompt ?? 0) + (completion ?? 0)
        : null;

  return { promptTokens: prompt, completionTokens: completion, totalTokens: total };
}

export function computeScanDurationMs(
  startedAt: Date | string,
  finishedAt?: Date | string | null,
): number | null {
  if (!finishedAt) return null;
  const start = startedAt instanceof Date ? startedAt.getTime() : new Date(startedAt).getTime();
  const finish = finishedAt instanceof Date ? finishedAt.getTime() : new Date(finishedAt).getTime();
  if (!Number.isFinite(start) || !Number.isFinite(finish)) return null;
  return Math.max(0, finish - start);
}

function sanitizeErrorMessage(err: unknown): string | null {
  if (!err) return null;
  const raw = err instanceof Error ? err.message : String(err);
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed.slice(0, 2000) : null;
}

function buildRecordPayload(input: RecordScanHistoryInput) {
  const startedAt =
    input.startedAt instanceof Date
      ? input.startedAt
      : input.startedAt
        ? new Date(input.startedAt)
        : new Date();
  const finishedAt =
    input.finishedAt === undefined
      ? input.status === "RUNNING"
        ? null
        : new Date()
      : input.finishedAt instanceof Date || input.finishedAt === null
        ? input.finishedAt
        : new Date(input.finishedAt);

  const tokens = normalizeOptionalTokenUsage(input.tokenUsage);
  const durationMs = computeScanDurationMs(startedAt, finishedAt);
  const skippedDetails = Array.isArray(input.skippedDetails)
    ? input.skippedDetails.filter((d) => d && typeof d.filename === "string").slice(0, 100)
    : undefined;

  return {
    userId: input.userId ?? null,
    repositoryId: input.repositoryId ?? null,
    repositoryFullName: input.repositoryFullName,
    pullRequestId: input.pullRequestId ?? null,
    prNumber: typeof input.prNumber === "number" ? input.prNumber : null,
    headSha: input.headSha ?? null,
    scanResultId: input.scanResultId ?? null,
    deliveryId: input.deliveryId ?? null,
    correlationId: input.correlationId ?? null,
    eventType: input.eventType || "pull_request",
    status: input.status,
    startedAt,
    finishedAt,
    durationMs,
    filesScanned: Math.max(0, Math.trunc(input.filesScanned ?? 0)),
    filesSkipped: Math.max(0, Math.trunc(input.filesSkipped ?? 0)),
    ...(skippedDetails !== undefined ? { skippedDetails } : {}),
    model: input.model ?? null,
    promptTokens: tokens.promptTokens,
    completionTokens: tokens.completionTokens,
    totalTokens: tokens.totalTokens,
    findingsCount: Math.max(0, Math.trunc(input.findingsCount ?? 0)),
    policyDecision: input.policyDecision ?? null,
    errorMessage: sanitizeErrorMessage(input.errorMessage),
  };
}

function mapScanHistoryRow(row: any): ScanHistoryRow {
  const startedAt = row.startedAt instanceof Date ? row.startedAt : new Date(row.startedAt);
  const finishedAt = row.finishedAt
    ? row.finishedAt instanceof Date
      ? row.finishedAt
      : new Date(row.finishedAt)
    : null;
  return {
    id: row.id,
    userId: row.userId ?? null,
    repositoryId: row.repositoryId ?? null,
    repositoryFullName: row.repositoryFullName,
    pullRequestId: row.pullRequestId ?? null,
    prNumber: typeof row.prNumber === "number" ? row.prNumber : null,
    headSha: row.headSha ?? null,
    scanResultId: row.scanResultId ?? null,
    deliveryId: row.deliveryId ?? null,
    correlationId: row.correlationId ?? null,
    eventType: row.eventType || "pull_request",
    status: normalizeScanHistoryStatus(row.status) ?? "FAILED",
    startedAt,
    finishedAt,
    durationMs:
      typeof row.durationMs === "number"
        ? row.durationMs
        : computeScanDurationMs(startedAt, finishedAt),
    filesScanned: Number(row.filesScanned ?? 0),
    filesSkipped: Number(row.filesSkipped ?? 0),
    skippedDetails: Array.isArray(row.skippedDetails) ? row.skippedDetails : [],
    model: row.model ?? null,
    promptTokens: typeof row.promptTokens === "number" ? row.promptTokens : null,
    completionTokens: typeof row.completionTokens === "number" ? row.completionTokens : null,
    totalTokens: typeof row.totalTokens === "number" ? row.totalTokens : null,
    findingsCount: Number(row.findingsCount ?? 0),
    policyDecision: row.policyDecision ?? null,
    errorMessage: row.errorMessage ?? null,
    createdAt: row.createdAt instanceof Date ? row.createdAt : new Date(row.createdAt ?? startedAt),
  };
}

/**
 * Records a completed, partial, skipped, or failed scan execution row in ScanHistory.
 * Never throws when optional persistence fails so webhook reliability isn't impacted.
 */
export async function recordWebhookScanHistory(
  input: RecordScanHistoryInput,
  db: ScanHistoryDbClient = prisma as unknown as ScanHistoryDbClient,
): Promise<ScanHistoryRow | null> {
  if (!db?.scanHistory || typeof db.scanHistory.create !== "function") {
    return null;
  }
  try {
    const created = await db.scanHistory.create({
      data: buildRecordPayload(input),
    });
    return created ? mapScanHistoryRow(created) : null;
  } catch (err) {
    console.warn("[ScanHistory] Failed to record scan history:", err);
    return null;
  }
}

export async function finalizeScanHistoryRecord(
  historyId: string | null | undefined,
  input: RecordScanHistoryInput,
  db: ScanHistoryDbClient = prisma as unknown as ScanHistoryDbClient,
): Promise<ScanHistoryRow | null> {
  if (!historyId || !db?.scanHistory || typeof db.scanHistory.update !== "function") {
    return recordWebhookScanHistory(input, db);
  }
  try {
    const updated = await db.scanHistory.update({
      where: { id: historyId },
      data: buildRecordPayload(input),
    });
    return updated ? mapScanHistoryRow(updated) : null;
  } catch (err) {
    console.warn("[ScanHistory] Failed to update scan history, falling back to create:", err);
    return recordWebhookScanHistory(input, db);
  }
}

export function buildScanHistoryScopeWhere(
  userId: string,
  filters: {
    repositoryId?: string | null;
    status?: string | null;
  } = {},
): Record<string, unknown> {
  const normalizedStatus = normalizeScanHistoryStatus(filters.status);
  const where: Record<string, unknown> = {
    OR: [{ userId }, { repository: { userId } }],
  };
  if (filters.repositoryId && filters.repositoryId.trim()) {
    where.repositoryId = filters.repositoryId.trim();
  }
  if (normalizedStatus) {
    where.status = normalizedStatus;
  }
  return where;
}

export async function listScanHistoryForUser(
  params: {
    userId: string;
    repositoryId?: string | null;
    status?: string | null;
    page?: number;
    pageSize?: number;
  },
  db: ScanHistoryDbClient = prisma as unknown as ScanHistoryDbClient,
): Promise<{
  items: ScanHistoryRow[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  repositories: Array<{ id: string; fullName: string }>;
}> {
  const page = Math.max(1, Math.floor(params.page ?? 1));
  const pageSize = Math.min(100, Math.max(1, Math.floor(params.pageSize ?? 25)));
  const where = buildScanHistoryScopeWhere(params.userId, {
    repositoryId: params.repositoryId,
    status: params.status,
  });

  if (!db?.scanHistory?.findMany || !db?.scanHistory?.count) {
    return { items: [], total: 0, page, pageSize, totalPages: 1, repositories: [] };
  }

  const [rawItems, total, repositories] = await Promise.all([
    db.scanHistory.findMany({
      where,
      orderBy: [{ startedAt: "desc" }, { id: "desc" }],
      skip: (page - 1) * pageSize,
      take: pageSize,
    }),
    db.scanHistory.count({ where }),
    db.repository?.findMany
      ? db.repository.findMany({
          where: { userId: params.userId },
          select: { id: true, fullName: true },
          orderBy: { fullName: "asc" },
        })
      : Promise.resolve([]),
  ]);

  return {
    items: (rawItems || []).map(mapScanHistoryRow),
    total,
    page,
    pageSize,
    totalPages: Math.max(1, Math.ceil(total / pageSize)),
    repositories: (repositories || []).map((r: any) => ({ id: r.id, fullName: r.fullName })),
  };
}

export async function getScanHistoryDetailForUser(
  params: { id: string; userId: string },
  db: ScanHistoryDbClient = prisma as unknown as ScanHistoryDbClient,
): Promise<ScanHistoryRow | null> {
  if (!db?.scanHistory?.findFirst) {
    return null;
  }
  const row = await db.scanHistory.findFirst({
    where: {
      id: params.id,
      OR: [{ userId: params.userId }, { repository: { userId: params.userId } }],
    },
  });
  return row ? mapScanHistoryRow(row) : null;
}
