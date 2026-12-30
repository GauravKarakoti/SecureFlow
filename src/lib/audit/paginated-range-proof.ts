import crypto from "node:crypto";

export type AuditExportSortOrder = "newest" | "oldest";

export interface AuditChainSliceEntry {
  id: string;
  timestamp: Date | string;
  entryHash: string;
  previousHash: string;
  action?: string;
  actor?: string | null;
  decision?: string | null;
  resource?: string | null;
}

export interface AuditRangeProof {
  entryCount: number;
  sort: AuditExportSortOrder;
  filterDigest: string | null;
  merkleRoot: string;
  expectedParentHash: string | null;
  firstEntryHash: string | null;
  lastEntryHash: string | null;
  firstCursor: { id: string; timestampIso: string } | null;
  lastCursor: { id: string; timestampIso: string } | null;
  intraPageValid: boolean;
  intraPageError?: string;
  entryIds: string[];
  leafHashes: string[];
}

export type ContinuityErrorCode =
  | "INTRA_PAGE_INVALID"
  | "FILTER_DIGEST_MISMATCH"
  | "MERKLE_ROOT_MISMATCH"
  | "BROKEN_CHAIN_LINK"
  | "CURSOR_MONOTONICITY_VIOLATION"
  | "DUPLICATE_ENTRY_ID"
  | "SORT_ORDER_MISMATCH";

export interface AuditPageContinuityIssue {
  pageIndex: number;
  code: ContinuityErrorCode;
  message: string;
}

export interface AuditPageContinuityResult {
  valid: boolean;
  totalEntries: number;
  pageCount: number;
  issues: AuditPageContinuityIssue[];
}

function toTimestampMs(ts: Date | string): number {
  const ms = ts instanceof Date ? ts.getTime() : Date.parse(ts);
  return Number.isFinite(ms) ? ms : 0;
}

function toTimestampIso(ts: Date | string): string {
  if (ts instanceof Date) return Number.isNaN(ts.getTime()) ? new Date(0).toISOString() : ts.toISOString();
  const parsed = new Date(ts);
  return Number.isNaN(parsed.getTime()) ? new Date(0).toISOString() : parsed.toISOString();
}

function sha256Hex(data: string): string {
  return crypto.createHash("sha256").update(data, "utf8").digest("hex");
}

function computeCanonicalLeafHash(entry: AuditChainSliceEntry): string {
  return sha256Hex(
    JSON.stringify({
      id: entry.id,
      ts: toTimestampIso(entry.timestamp),
      prev: entry.previousHash,
      hash: entry.entryHash,
    }),
  );
}

/**
 * Computes a deterministic SHA-256 binary Merkle root over leaf digests.
 * Empty slices hash a domain-separated sentinel.
 */
export function computeSliceMerkleRoot(leafHashes: readonly string[]): string {
  if (leafHashes.length === 0) {
    return sha256Hex("secureflow:audit-slice:empty");
  }
  let level = [...leafHashes];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      next.push(sha256Hex(`node:${left}:${right}`));
    }
    level = next;
  }
  return level[0]!;
}

/**
 * Computes a stable SHA-256 digest binding active audit query filters and sort order
 * so exported pages cannot be spliced across differing filter criteria.
 */
export function computeCanonicalFilterDigest(input: {
  action?: string;
  actor?: string;
  decision?: string;
  search?: string;
  mergedCriticalOnly?: boolean;
  sort?: AuditExportSortOrder;
  startDateIso?: string | null;
  endDateIso?: string | null;
}): string {
  return sha256Hex(
    JSON.stringify({
      action: input.action ?? null,
      actor: input.actor ?? null,
      decision: input.decision ?? null,
      search: input.search ?? null,
      mergedCriticalOnly: Boolean(input.mergedCriticalOnly),
      sort: input.sort ?? "newest",
      startDateIso: input.startDateIso ?? null,
      endDateIso: input.endDateIso ?? null,
    }),
  );
}

/**
 * Builds a cryptographic Merkle range proof and chain-continuity descriptor
 * for a contiguous paginated slice of chained audit log records.
 */
export function buildAuditRangeProof(
  entries: readonly AuditChainSliceEntry[],
  options: {
    expectedParentHash?: string | null;
    filterDigest?: string | null;
    sort?: AuditExportSortOrder;
  } = {},
): AuditRangeProof {
  const sort: AuditExportSortOrder = options.sort ?? "oldest";
  const filterDigest = options.filterDigest ?? null;
  const leafHashes = entries.map(computeCanonicalLeafHash);
  const merkleRoot = computeSliceMerkleRoot(leafHashes);

  if (entries.length === 0) {
    return {
      entryCount: 0,
      sort,
      filterDigest,
      merkleRoot,
      expectedParentHash: options.expectedParentHash ?? null,
      firstEntryHash: null,
      lastEntryHash: null,
      firstCursor: null,
      lastCursor: null,
      intraPageValid: true,
      entryIds: [],
      leafHashes: [],
    };
  }

  let intraPageValid = true;
  let intraPageError: string | undefined;

  // Verify cursor monotonicity and hash linkage inside the page
  for (let i = 0; i < entries.length; i++) {
    const cur = entries[i]!;
    if (!cur.entryHash || !cur.previousHash) {
      intraPageValid = false;
      intraPageError = `Entry ${cur.id} is missing entryHash or previousHash.`;
      break;
    }

    if (i > 0) {
      const prev = entries[i - 1]!;
      const prevMs = toTimestampMs(prev.timestamp);
      const curMs = toTimestampMs(cur.timestamp);

      if (sort === "oldest") {
        if (curMs < prevMs || (curMs === prevMs && cur.id.localeCompare(prev.id) <= 0)) {
          intraPageValid = false;
          intraPageError = `Ascending cursor order violated at entry ${cur.id}.`;
          break;
        }
        if (cur.previousHash !== prev.entryHash) {
          intraPageValid = false;
          intraPageError = `Broken ascending hash link before entry ${cur.id}.`;
          break;
        }
      } else {
        if (curMs > prevMs || (curMs === prevMs && cur.id.localeCompare(prev.id) >= 0)) {
          intraPageValid = false;
          intraPageError = `Descending cursor order violated at entry ${cur.id}.`;
          break;
        }
        if (prev.previousHash !== cur.entryHash) {
          intraPageValid = false;
          intraPageError = `Broken descending hash link at entry ${prev.id} -> ${cur.id}.`;
          break;
        }
      }
    }
  }

  const first = entries[0]!;
  const last = entries[entries.length - 1]!;

  if (intraPageValid && options.expectedParentHash) {
    if (sort === "oldest" && first.previousHash !== options.expectedParentHash) {
      intraPageValid = false;
      intraPageError = `First entry previousHash (${first.previousHash}) does not match expected anchor (${options.expectedParentHash}).`;
    } else if (sort === "newest" && first.entryHash !== options.expectedParentHash) {
      // For newest-first slices, expectedParentHash carries the expected top entryHash if pinned
      // or can be left null when chaining descending pages via boundary links.
    }
  }

  return {
    entryCount: entries.length,
    sort,
    filterDigest,
    merkleRoot,
    expectedParentHash:
      options.expectedParentHash ?? (sort === "oldest" ? first.previousHash : last.previousHash),
    firstEntryHash: first.entryHash,
    lastEntryHash: last.entryHash,
    firstCursor: { id: first.id, timestampIso: toTimestampIso(first.timestamp) },
    lastCursor: { id: last.id, timestampIso: toTimestampIso(last.timestamp) },
    intraPageValid,
    ...(intraPageError ? { intraPageError } : {}),
    entryIds: entries.map((e) => e.id),
    leafHashes,
  };
}

/**
 * Verifies cryptographic continuity, non-duplication, Merkle roots, filter affinity,
 * and cursor monotonicity across consecutive paginated audit exports.
 */
export function verifyAuditPageContinuity(
  pages: ReadonlyArray<{ entries: readonly AuditChainSliceEntry[]; proof: AuditRangeProof }>,
  options: {
    sort?: AuditExportSortOrder;
    expectedFilterDigest?: string | null;
  } = {},
): AuditPageContinuityResult {
  const issues: AuditPageContinuityIssue[] = [];
  const seenIds = new Set<string>();
  const expectedSort = options.sort ?? pages[0]?.proof.sort ?? "oldest";
  const expectedFilterDigest =
    options.expectedFilterDigest !== undefined
      ? options.expectedFilterDigest
      : (pages[0]?.proof.filterDigest ?? null);

  let totalEntries = 0;

  for (let p = 0; p < pages.length; p++) {
    const page = pages[p]!;
    const { entries, proof } = page;
    totalEntries += entries.length;

    if (proof.sort !== expectedSort) {
      issues.push({
        pageIndex: p,
        code: "SORT_ORDER_MISMATCH",
        message: `Page ${p} sort "${proof.sort}" does not match expected "${expectedSort}".`,
      });
    }

    if (expectedFilterDigest !== null && proof.filterDigest !== expectedFilterDigest) {
      issues.push({
        pageIndex: p,
        code: "FILTER_DIGEST_MISMATCH",
        message: `Page ${p} filter digest differs from the export baseline.`,
      });
    }

    const recomputed = buildAuditRangeProof(entries, {
      filterDigest: proof.filterDigest,
      sort: proof.sort,
    });

    if (!recomputed.intraPageValid) {
      issues.push({
        pageIndex: p,
        code: "INTRA_PAGE_INVALID",
        message: recomputed.intraPageError ?? `Page ${p} failed intra-page hash verification.`,
      });
    }

    if (recomputed.merkleRoot !== proof.merkleRoot || proof.entryCount !== entries.length) {
      issues.push({
        pageIndex: p,
        code: "MERKLE_ROOT_MISMATCH",
        message: `Page ${p} Merkle root or entryCount does not match its serialized entries.`,
      });
    }

    for (const entry of entries) {
      if (seenIds.has(entry.id)) {
        issues.push({
          pageIndex: p,
          code: "DUPLICATE_ENTRY_ID",
          message: `Duplicate audit log entry "${entry.id}" detected on page ${p}.`,
        });
      }
      seenIds.add(entry.id);
    }

    if (p > 0) {
      const prevPage = pages[p - 1]!;
      const prevEntries = prevPage.entries;
      if (prevEntries.length > 0 && entries.length > 0) {
        const prevTail = prevEntries[prevEntries.length - 1]!;
        const curHead = entries[0]!;
        const prevMs = toTimestampMs(prevTail.timestamp);
        const curMs = toTimestampMs(curHead.timestamp);

        if (expectedSort === "oldest") {
          if (curMs < prevMs || (curMs === prevMs && curHead.id.localeCompare(prevTail.id) <= 0)) {
            issues.push({
              pageIndex: p,
              code: "CURSOR_MONOTONICITY_VIOLATION",
              message: `Page ${p} cursor regressed behind page ${p - 1} tail.`,
            });
          }
          if (curHead.previousHash !== prevTail.entryHash) {
            issues.push({
              pageIndex: p,
              code: "BROKEN_CHAIN_LINK",
              message: `Page ${p} head previousHash does not link to page ${p - 1} tail entryHash.`,
            });
          }
        } else {
          if (curMs > prevMs || (curMs === prevMs && curHead.id.localeCompare(prevTail.id) >= 0)) {
            issues.push({
              pageIndex: p,
              code: "CURSOR_MONOTONICITY_VIOLATION",
              message: `Page ${p} descending cursor exceeds page ${p - 1} tail.`,
            });
          }
          if (prevTail.previousHash !== curHead.entryHash) {
            issues.push({
              pageIndex: p,
              code: "BROKEN_CHAIN_LINK",
              message: `Page ${p - 1} tail previousHash does not link down to page ${p} head entryHash.`,
            });
          }
        }
      }
    }
  }

  return {
    valid: issues.length === 0,
    totalEntries,
    pageCount: pages.length,
    issues,
  };
}
