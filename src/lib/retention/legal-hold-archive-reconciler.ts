import crypto from "node:crypto";
import { gunzipSync } from "node:zlib";

export type LegalHoldScopeKind = "ORG" | "INSTALLATION" | "REPOSITORY" | "FINDING";

export interface CascadeLegalHoldRecord {
  id: string;
  scope: LegalHoldScopeKind;
  targetId: string;
  released?: boolean;
  expiresAtMs?: number | null;
}

export interface RetentionCandidateRow {
  id: string;
  organizationId?: string | null;
  installationId?: string | null;
  repositoryId?: string | null;
  findingId?: string | null;
}

export interface HeldRetentionCandidate<T extends RetentionCandidateRow> {
  candidate: T;
  holdId: string;
  scope: LegalHoldScopeKind;
  targetId: string;
}

export interface ResolveCascadeLegalHoldResult<T extends RetentionCandidateRow> {
  eligible: T[];
  held: HeldRetentionCandidate<T>[];
  eligibleIds: string[];
  heldIds: string[];
  skippedDueToLegalHoldCount: number;
}

export interface VerifyArchiveBeforePurgeInput {
  expectedRowIds: readonly string[];
  archivedPayload: Buffer | string;
  expectedSha256: string;
}

export interface VerifyArchiveBeforePurgeResult {
  authorized: boolean;
  status: "VERIFIED" | "ABORTED_ARCHIVE_MISMATCH";
  reason?: string;
  actualSha256: string;
  expectedCount: number;
  archivedCount: number;
  missingRowIds: string[];
}

function isHoldActive(hold: CascadeLegalHoldRecord, nowMs: number): boolean {
  if (hold.released) return false;
  if (
    typeof hold.expiresAtMs === "number" &&
    Number.isFinite(hold.expiresAtMs) &&
    hold.expiresAtMs <= nowMs
  ) {
    return false;
  }
  return Boolean(hold.targetId?.trim());
}

/**
 * Evaluates hierarchical legal holds (`ORG` -> `INSTALLATION` -> `REPOSITORY` -> `FINDING`)
 * against candidate rows prior to retention `deleteMany`, excluding every child
 * row linked to an active hold and tracking skipped counts cleanly.
 */
export function resolveCascadeLegalHoldExclusions<T extends RetentionCandidateRow>(input: {
  candidates: readonly T[];
  activeHolds: readonly CascadeLegalHoldRecord[];
  nowMs?: number;
}): ResolveCascadeLegalHoldResult<T> {
  const nowMs =
    typeof input.nowMs === "number" && Number.isFinite(input.nowMs) ? input.nowMs : Date.now();

  const holdMap = new Map<LegalHoldScopeKind, Map<string, CascadeLegalHoldRecord>>([
    ["ORG", new Map()],
    ["INSTALLATION", new Map()],
    ["REPOSITORY", new Map()],
    ["FINDING", new Map()],
  ]);

  for (const hold of input.activeHolds) {
    if (!isHoldActive(hold, nowMs)) continue;
    holdMap.get(hold.scope)?.set(hold.targetId.trim(), hold);
  }

  const eligible: T[] = [];
  const held: HeldRetentionCandidate<T>[] = [];
  const eligibleIds: string[] = [];
  const heldIds: string[] = [];

  for (const candidate of input.candidates) {
    const checks: Array<{ scope: LegalHoldScopeKind; val?: string | null }> = [
      { scope: "ORG", val: candidate.organizationId },
      { scope: "INSTALLATION", val: candidate.installationId },
      { scope: "REPOSITORY", val: candidate.repositoryId },
      { scope: "FINDING", val: candidate.findingId ?? candidate.id },
    ];

    let matchedHold: { hold: CascadeLegalHoldRecord; targetId: string } | undefined;
    for (const check of checks) {
      const targetId = check.val?.trim();
      if (!targetId) continue;
      const found = holdMap.get(check.scope)?.get(targetId);
      if (found) {
        matchedHold = { hold: found, targetId };
        break;
      }
    }

    if (matchedHold) {
      held.push({
        candidate,
        holdId: matchedHold.hold.id,
        scope: matchedHold.hold.scope,
        targetId: matchedHold.targetId,
      });
      heldIds.push(candidate.id);
    } else {
      eligible.push(candidate);
      eligibleIds.push(candidate.id);
    }
  }

  return {
    eligible,
    held,
    eligibleIds,
    heldIds,
    skippedDueToLegalHoldCount: held.length,
  };
}

/**
 * Verifies archive SHA-256 checksum, payload integrity (including gzip JSONL
 * decoding), and complete expected row-ID coverage BEFORE authorizing irreversible
 * database `deleteMany` operations.
 */
export function verifyArchiveIntegrityBeforePurge(
  input: VerifyArchiveBeforePurgeInput,
): VerifyArchiveBeforePurgeResult {
  const expectedIds = Array.from(
    new Set(input.expectedRowIds.map((id) => String(id).trim()).filter(Boolean)),
  );
  const buf =
    typeof input.archivedPayload === "string"
      ? Buffer.from(input.archivedPayload, "utf8")
      : input.archivedPayload;

  const actualSha256 = crypto.createHash("sha256").update(buf).digest("hex");

  if (buf.byteLength === 0) {
    return {
      authorized: false,
      status: "ABORTED_ARCHIVE_MISMATCH",
      reason: "Archive payload is empty; refusing purge.",
      actualSha256,
      expectedCount: expectedIds.length,
      archivedCount: 0,
      missingRowIds: expectedIds,
    };
  }

  if (actualSha256.toLowerCase() !== input.expectedSha256.trim().toLowerCase()) {
    return {
      authorized: false,
      status: "ABORTED_ARCHIVE_MISMATCH",
      reason: `Archive SHA-256 mismatch (expected ${input.expectedSha256}, got ${actualSha256}).`,
      actualSha256,
      expectedCount: expectedIds.length,
      archivedCount: 0,
      missingRowIds: expectedIds,
    };
  }

  let jsonlText: string;
  try {
    const isGzip = buf.byteLength >= 2 && buf[0] === 0x1f && buf[1] === 0x8b;
    jsonlText = (isGzip ? gunzipSync(buf) : buf).toString("utf8");
  } catch {
    return {
      authorized: false,
      status: "ABORTED_ARCHIVE_MISMATCH",
      reason: "Archive payload failed gzip decompression; refusing purge.",
      actualSha256,
      expectedCount: expectedIds.length,
      archivedCount: 0,
      missingRowIds: expectedIds,
    };
  }

  const archivedIds = new Set<string>();
  let archivedCount = 0;

  for (const rawLine of jsonlText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(line) as Record<string, unknown>;
    } catch {
      return {
        authorized: false,
        status: "ABORTED_ARCHIVE_MISMATCH",
        reason: "Archive payload contains malformed JSONL entry; refusing purge.",
        actualSha256,
        expectedCount: expectedIds.length,
        archivedCount,
        missingRowIds: expectedIds.filter((id) => !archivedIds.has(id)),
      };
    }

    archivedCount += 1;
    const dataObj =
      parsed.data && typeof parsed.data === "object"
        ? (parsed.data as Record<string, unknown>)
        : parsed;
    if (typeof dataObj.id === "string" && dataObj.id.trim()) {
      archivedIds.add(dataObj.id.trim());
    }
  }

  const missingRowIds = expectedIds.filter((id) => !archivedIds.has(id));
  if (missingRowIds.length > 0 || archivedCount < expectedIds.length) {
    return {
      authorized: false,
      status: "ABORTED_ARCHIVE_MISMATCH",
      reason: `Archive missing ${missingRowIds.length} expected row ID(s) (archived ${archivedCount}/${expectedIds.length}).`,
      actualSha256,
      expectedCount: expectedIds.length,
      archivedCount,
      missingRowIds,
    };
  }

  return {
    authorized: true,
    status: "VERIFIED",
    actualSha256,
    expectedCount: expectedIds.length,
    archivedCount,
    missingRowIds: [],
  };
}
