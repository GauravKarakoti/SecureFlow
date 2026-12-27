/**
 * Deterministic findings cursor-pagination query normalizer and
 * filter-preserving builder (#2695).
 */
import crypto from "node:crypto";
import type { NormalizedFindingsQuery } from "./query";
import {
  decodeAndVerifyScopeBoundCursor,
  encodeScopeBoundCursor,
  type ScopedSignedCursorResult,
} from "../pagination/signed-cursor-guard";

export interface CursorPayload {
  v: 1;
  id: string;
  sortKey: string;
  dir: "next" | "prev";
  filterHash: string;
}

export type CursorDecodeResult =
  | { valid: true; payload: CursorPayload }
  | { valid: false; reason: "malformed" | "filter_mismatch" };

export interface CursorPaginationPlan {
  query: NormalizedFindingsQuery;
  filterHash: string;
  cursor: CursorPayload | null;
  cursorStatus: "none" | "valid" | "malformed" | "filter_mismatch";
  limit: number;
}

const MIN_LIMIT = 1;
const MAX_LIMIT = 100;

export function clampCursorLimit(limit: unknown, fallback = 20): number {
  const num = typeof limit === "number" ? limit : Number(limit);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(MIN_LIMIT, Math.min(MAX_LIMIT, Math.floor(num)));
}

export function computeFilterSignature(query: NormalizedFindingsQuery): string {
  const canonical = {
    severity: [...query.severity].sort(),
    confidence: [...query.confidence].sort(),
    type: [...query.type].sort(),
    status: [...query.status].sort(),
    category: [...query.category].sort(),
    repositoryId: query.repositoryId ?? null,
    search: query.search ?? null,
    sort: query.sort,
    from: query.from ?? null,
    to: query.to ?? null,
    expiring: query.expiring ?? null,
    assignee: query.assignee ?? null,
    tab: query.tab ?? null,
    tag: query.tag ?? null,
    source: query.source ?? null,
    pathPrefix: query.pathPrefix ?? null,
  };

  return crypto
    .createHash("sha256")
    .update(JSON.stringify(canonical))
    .digest("hex")
    .slice(0, 16);
}

export function encodeFilterBoundCursor(input: {
  id: string;
  sortKey: string;
  dir: "next" | "prev";
  filterHash: string;
}): string {
  const payload: CursorPayload = {
    v: 1,
    id: input.id,
    sortKey: input.sortKey,
    dir: input.dir,
    filterHash: input.filterHash,
  };
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
}

export function decodeFilterBoundCursor(
  cursor: string,
  expectedFilterHash: string,
): CursorDecodeResult {
  try {
    const raw = Buffer.from(cursor, "base64url").toString("utf8");
    const parsed = JSON.parse(raw) as Partial<CursorPayload>;
    if (
      parsed.v !== 1 ||
      typeof parsed.id !== "string" ||
      parsed.id.length === 0 ||
      typeof parsed.sortKey !== "string" ||
      (parsed.dir !== "next" && parsed.dir !== "prev") ||
      typeof parsed.filterHash !== "string"
    ) {
      return { valid: false, reason: "malformed" };
    }

    if (parsed.filterHash !== expectedFilterHash) {
      return { valid: false, reason: "filter_mismatch" };
    }

    return {
      valid: true,
      payload: parsed as CursorPayload,
    };
  } catch {
    return { valid: false, reason: "malformed" };
  }
}

export function buildCursorPaginationPlan(
  query: NormalizedFindingsQuery,
): CursorPaginationPlan {
  const filterHash = computeFilterSignature(query);
  const limit = clampCursorLimit(query.limit ?? query.pageSize, query.pageSize);
  const rawCursor = query.cursor?.trim();

  if (!rawCursor) {
    return {
      query,
      filterHash,
      cursor: null,
      cursorStatus: "none",
      limit,
    };
  }

  const decoded = decodeFilterBoundCursor(rawCursor, filterHash);
  if (!decoded.valid) {
    return {
      query: { ...query, cursor: null },
      filterHash,
      cursor: null,
      cursorStatus: decoded.reason,
      limit,
    };
  }

  return {
    query,
    filterHash,
    cursor: decoded.payload,
    cursorStatus: "valid",
    limit,
  };
}

export function encodeSignedFilterCursor(
  input: {
    id: string;
    sortKey: string;
    dir: "next" | "prev";
    filterHash: string;
  },
  secret: string,
  options: { ttlMs?: number; nowMs?: number } = {},
): string {
  const payload: CursorPayload = {
    v: 1,
    id: input.id,
    sortKey: input.sortKey,
    dir: input.dir,
    filterHash: input.filterHash,
  };
  return encodeScopeBoundCursor(payload, secret, {
    scope: `findings:${input.filterHash}`,
    ttlMs: options.ttlMs,
    nowMs: options.nowMs,
  });
}

export function decodeSignedFilterCursor(
  token: string | null | undefined,
  secret: string,
  expectedFilterHash: string,
  nowMs?: number,
): ScopedSignedCursorResult<CursorPayload> {
  return decodeAndVerifyScopeBoundCursor<CursorPayload>(token, secret, {
    expectedScope: `findings:${expectedFilterHash}`,
    nowMs,
  });
}
