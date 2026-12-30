/**
 * GET /api/audit/export — authenticated streaming CSV / JSON export of audit logs
 * matching `/dashboard/audit` filters, scoped strictly to the signed-in user.
 */

import { NextRequest, NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { authenticateUserOrToken } from "@/lib/auth/api-token";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { streamCsv } from "@/lib/utils/csv-stream";
import { streamJson } from "@/lib/utils/json-stream";
import { exportResponse, parseDateParam, parseLimitParam } from "@/lib/utils/export-response";

export const dynamic = "force-dynamic";

export const AUDIT_EXPORT_COLUMNS = [
  "id",
  "action",
  "userId",
  "actor",
  "resource",
  "decision",
  "metadata",
  "timestamp",
  "previousHash",
  "entryHash",
] as const;

export const AUDIT_EXPORT_BATCH_SIZE = 500;
export const MAX_AUDIT_EXPORT_ROWS = 50_000;
const MAX_SEARCH_LENGTH = 200;

export type AuditExportSort = "newest" | "oldest";

export interface AuditExportQuery {
  action?: string;
  actor?: string;
  decision?: string;
  search?: string;
  from?: Date;
  to?: Date;
  armoriqOnly: boolean;
  sort: AuditExportSort;
  limit: number;
}

export interface AuditExportCursor {
  timestamp: Date;
  id: string;
}

/**
 * Parse a `from` / `to` query parameter, expanding date-only `YYYY-MM-DD` values
 * to start/end of day in UTC so inclusive date-picker filters match on-screen results.
 */
export function parseAuditDateParam(
  raw: string | null,
  name: string,
  endOfDay: boolean,
): Date | undefined {
  if (raw === null) return undefined;
  const trimmed = raw.trim();
  if (trimmed === "") return undefined;

  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    const iso = endOfDay ? `${trimmed}T23:59:59.999Z` : `${trimmed}T00:00:00.000Z`;
    const parsed = new Date(iso);
    if (Number.isNaN(parsed.getTime())) {
      throw new AppError(`Invalid \`${name}\` parameter: expected an ISO-8601 date.`, 400);
    }
    return parsed;
  }

  return parseDateParam(trimmed, name);
}

/** Parse and validate query parameters matching `/dashboard/audit` filters. */
export function parseAuditExportQuery(searchParams: URLSearchParams): AuditExportQuery {
  const rawAction = searchParams.get("action")?.trim();
  const action = rawAction && rawAction !== "ALL" ? rawAction : undefined;

  const rawActor = searchParams.get("actor")?.trim();
  const actor = rawActor && rawActor !== "ALL" ? rawActor : undefined;

  const rawDecision = searchParams.get("decision")?.trim();
  const decision = rawDecision && rawDecision !== "ALL" ? rawDecision : undefined;

  const rawSearch = (searchParams.get("q") ?? searchParams.get("search"))?.trim();
  const search = rawSearch ? rawSearch.slice(0, MAX_SEARCH_LENGTH) : undefined;

  const from = parseAuditDateParam(searchParams.get("from"), "from", false);
  const to = parseAuditDateParam(searchParams.get("to"), "to", true);

  if (from && to && from > to) {
    throw new AppError("Invalid range: `from` is after `to`.", 400);
  }

  const armoriqRaw = searchParams.get("armoriq") ?? searchParams.get("armoriqOnly");
  const armoriqOnly = armoriqRaw === "1" || armoriqRaw === "true";

  const sort: AuditExportSort = searchParams.get("sort") === "oldest" ? "oldest" : "newest";
  const limit =
    parseLimitParam(searchParams.get("limit"), MAX_AUDIT_EXPORT_ROWS) ?? MAX_AUDIT_EXPORT_ROWS;

  return {
    action,
    actor,
    decision,
    search,
    from,
    to,
    armoriqOnly,
    sort,
    limit,
  };
}

/**
 * Build the Prisma `where` clause scoped to `userId` with all active filters.
 */
export function buildAuditExportWhere(
  userId: string,
  query: Omit<AuditExportQuery, "sort" | "limit">,
): Record<string, unknown> {
  const where: Record<string, unknown> = { userId };

  if (query.action) where.action = query.action;
  if (query.actor) where.actor = query.actor;
  if (query.decision) where.decision = query.decision;

  if (query.from || query.to) {
    where.timestamp = {
      ...(query.from && { gte: query.from }),
      ...(query.to && { lte: query.to }),
    };
  }

  const andClauses: Record<string, unknown>[] = [];

  if (query.search) {
    andClauses.push({
      OR: [
        { action: { contains: query.search, mode: "insensitive" } },
        { actor: { contains: query.search, mode: "insensitive" } },
        { resource: { contains: query.search, mode: "insensitive" } },
        { decision: { contains: query.search, mode: "insensitive" } },
      ],
    });
  }

  if (query.armoriqOnly) {
    andClauses.push({
      OR: [
        { action: { startsWith: "ARMORIQ_" } },
        { metadata: { path: ["isArmorIQ"], equals: true } },
      ],
    });
  }

  if (andClauses.length > 0) {
    where.AND = andClauses;
  }

  return where;
}

/** Combine the filtered `where` with keyset pagination cursor without clobbering `OR`. */
export function buildAuditExportPageWhere(
  filter: Record<string, unknown>,
  cursor: AuditExportCursor | null,
  sort: AuditExportSort = "newest",
): Record<string, unknown> {
  if (!cursor) return filter;

  const comparator = sort === "oldest" ? "gt" : "lt";
  return {
    AND: [
      filter,
      {
        OR: [
          { timestamp: { [comparator]: cursor.timestamp } },
          { timestamp: cursor.timestamp, id: { gt: cursor.id } },
        ],
      },
    ],
  };
}

export function toAuditExportRow(log: {
  id: string;
  action: string;
  userId: string | null;
  actor?: string | null;
  resource: string;
  decision: string | null;
  metadata?: unknown;
  timestamp: Date | string;
  previousHash?: string | null;
  entryHash?: string | null;
}): Record<(typeof AUDIT_EXPORT_COLUMNS)[number], unknown> {
  return {
    id: log.id,
    action: log.action,
    userId: log.userId ?? "",
    actor: log.actor ?? "",
    resource: log.resource,
    decision: log.decision ?? "INFO",
    metadata: log.metadata ?? null,
    timestamp: new Date(log.timestamp).toISOString(),
    previousHash: log.previousHash ?? "",
    entryHash: log.entryHash ?? "",
  };
}

export function auditExportFilename(format: "csv" | "json", now: Date = new Date()): string {
  const ext = format === "json" ? "json" : "csv";
  return `secureflow-audit-logs-${now.toISOString().slice(0, 10)}.${ext}`;
}

async function fetchAuditExportBatch(
  cursor: AuditExportCursor | null,
  take: number,
  filter: Record<string, unknown>,
  sort: AuditExportSort,
) {
  const rows = await prisma.auditLog.findMany({
    where: buildAuditExportPageWhere(filter, cursor, sort),
    orderBy: [{ timestamp: sort === "oldest" ? "asc" : "desc" }, { id: "asc" }],
    take,
    select: {
      id: true,
      userId: true,
      actor: true,
      action: true,
      resource: true,
      decision: true,
      metadata: true,
      timestamp: true,
      previousHash: true,
      entryHash: true,
    },
  });

  const last = rows[rows.length - 1];
  return {
    rows: rows.map((row: any) => toAuditExportRow(row)),
    nextCursor: last ? { timestamp: new Date(last.timestamp), id: last.id } : null,
  };
}

async function handler(req: NextRequest) {
  const authRes = await authenticateUserOrToken(req, { requiredScopes: ["audit:read"] });
  if (!authRes.ok) {
    throw new AppError(authRes.message, authRes.status);
  }

  const rawFormat = req.nextUrl.searchParams.get("format")?.trim().toLowerCase();
  if (rawFormat && rawFormat !== "csv" && rawFormat !== "json") {
    throw new AppError(`Unsupported export format "${rawFormat}". Expected "csv" or "json".`, 400);
  }
  const format: "csv" | "json" = rawFormat === "json" ? "json" : "csv";

  const query = parseAuditExportQuery(req.nextUrl.searchParams);
  const filter = buildAuditExportWhere(authRes.userId, query);

  if (format === "json") {
    const body = streamJson<AuditExportCursor>(
      (cursor, take) => fetchAuditExportBatch(cursor, take, filter, query.sort),
      {
        batchSize: AUDIT_EXPORT_BATCH_SIZE,
        maxRows: query.limit,
      },
    );

    return exportResponse(body, {
      contentType: "application/json; charset=utf-8",
      filename: auditExportFilename("json"),
      limit: query.limit,
    });
  }

  const body = streamCsv<AuditExportCursor>(
    (cursor, take) => fetchAuditExportBatch(cursor, take, filter, query.sort),
    {
      headers: [...AUDIT_EXPORT_COLUMNS],
      batchSize: AUDIT_EXPORT_BATCH_SIZE,
      maxRows: query.limit,
    },
  );

  return exportResponse(body, {
    contentType: "text/csv; charset=utf-8",
    filename: auditExportFilename("csv"),
    limit: query.limit,
  });
}

export const GET = withRateLimit(
  withErrorHandler(handler, { routeLabel: "GET /api/audit/export" }) as (
    req: NextRequest,
  ) => Promise<NextResponse>,
  { ...TIERS.ADMIN, keyPrefix: "audit:export" },
);
