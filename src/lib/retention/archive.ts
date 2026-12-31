/**
 * Retention Audit Archiver (#2734).
 *
 * Optionally exports purged `Finding` and `AuditLog` records to masked,
 * gzip-compressed JSON Lines (`.jsonl.gz`) files before deletion proceeds.
 *
 * Safety invariants:
 *  - Off by default unless `RETENTION_ARCHIVE_DIR` or explicit `archiveDir` is configured.
 *  - Secrets in snippets, explanations, remediations, and metadata are redacted before serialization.
 *  - Files are written atomically via temp file + rename before callers delete database rows.
 */

import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { gzipSync } from "node:zlib";
import { maskFindingText, REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";

export type ArchiveRecordType = "finding" | "auditLog";

export interface RetentionArchiveEntry {
  recordType: ArchiveRecordType;
  archivedAt: string;
  retentionCutoff: string;
  data: Record<string, unknown>;
}

export interface ArchiveRecordInput {
  recordType: ArchiveRecordType;
  retentionCutoff: string;
  data: Record<string, unknown>;
}

export type ArchiveFileWriter = (filePath: string, data: Buffer) => Promise<void>;

export interface WriteRetentionArchiveParams {
  archiveDir: string;
  filePrefix: string;
  records: readonly ArchiveRecordInput[];
  archivedAt?: Date;
  batchIndex?: number;
  writer?: ArchiveFileWriter;
}

const SENSITIVE_ARCHIVE_KEY_PATTERN =
  /^(?:token|secret|password|passwd|pwd|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|private[_-]?key|signing[_-]?key|signing[_-]?secret|webhook[_-]?secret|encryption[_-]?key|authorization|cookie|credential)$/i;

/**
 * Resolves the optional archive directory.
 * Returns `null` when unset or blank so archiving stays off by default.
 */
export function resolveRetentionArchiveDir(
  configured?: string | null,
  env: Record<string, string | undefined> = process.env,
): string | null {
  const candidate = configured !== undefined ? configured : env.RETENTION_ARCHIVE_DIR;
  if (typeof candidate !== "string") return null;
  const trimmed = candidate.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Recursively masks secret values inside an archived record so gzipped JSONL
 * evidence files contain no plaintext credentials or unmasked code secrets.
 */
export function sanitizeArchiveValue(
  value: unknown,
  propertyKey?: string,
  seen: WeakSet<object> = new WeakSet(),
): unknown {
  if (value === null || value === undefined) return value;
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "bigint") return value.toString();

  if (typeof value === "string") {
    if (propertyKey && SENSITIVE_ARCHIVE_KEY_PATTERN.test(propertyKey) && value.length > 0) {
      return REDACTION_PLACEHOLDER;
    }
    return maskFindingText(value);
  }

  if (typeof value === "number" || typeof value === "boolean") {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((item) => sanitizeArchiveValue(item, undefined, seen));
  }

  if (typeof value === "object") {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = sanitizeArchiveValue(v, k, seen);
    }
    return out;
  }

  return String(value);
}

/**
 * Masks and wraps archive input entries into final JSONL envelope records.
 */
export function prepareArchiveEntries(
  records: readonly ArchiveRecordInput[],
  archivedAt: Date = new Date(),
): RetentionArchiveEntry[] {
  const archivedAtIso = archivedAt.toISOString();
  return records.map((record) => ({
    recordType: record.recordType,
    archivedAt: archivedAtIso,
    retentionCutoff: record.retentionCutoff,
    data: sanitizeArchiveValue(record.data) as Record<string, unknown>,
  }));
}

/**
 * Serializes masked entries as UTF-8 JSON Lines compressed with gzip.
 */
export function serializeArchiveJsonl(entries: readonly RetentionArchiveEntry[]): Buffer {
  const jsonl = entries.map((entry) => JSON.stringify(entry)).join("\n") + "\n";
  return gzipSync(Buffer.from(jsonl, "utf8"));
}

async function defaultAtomicWriter(filePath: string, data: Buffer): Promise<void> {
  const dir = path.dirname(filePath);
  await fs.mkdir(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`,
  );
  try {
    await fs.writeFile(tmpPath, data);
    await fs.rename(tmpPath, filePath);
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  }
}

/**
 * Writes purged records to a masked `.jsonl.gz` file inside `archiveDir`.
 * Returns `null` when `records` is empty; throws if the write fails so
 * callers must not proceed with deletion.
 */
export async function writeRetentionArchiveFile(
  params: WriteRetentionArchiveParams,
): Promise<{ filePath: string; recordCount: number; bytes: number } | null> {
  if (params.records.length === 0) {
    return null;
  }

  const archivedAt = params.archivedAt ?? new Date();
  const safePrefix = params.filePrefix.replace(/[^a-zA-Z0-9_-]/g, "-");
  const safeTs = archivedAt.toISOString().replace(/[:.]/g, "-");
  const batchSuffix =
    typeof params.batchIndex === "number" ? `-b${String(params.batchIndex).padStart(4, "0")}` : "";
  const nonce = crypto.randomBytes(3).toString("hex");
  const filename = `${safePrefix}-${safeTs}${batchSuffix}-${nonce}.jsonl.gz`;
  const filePath = path.join(params.archiveDir, filename);

  const entries = prepareArchiveEntries(params.records, archivedAt);
  const payload = serializeArchiveJsonl(entries);

  const write = params.writer ?? defaultAtomicWriter;
  await write(filePath, payload);

  return {
    filePath,
    recordCount: entries.length,
    bytes: payload.byteLength,
  };
}

import {
  verifyArchiveIntegrityBeforePurge,
  type VerifyArchiveBeforePurgeInput,
  type VerifyArchiveBeforePurgeResult,
} from "./legal-hold-archive-reconciler";

/**
 * Verifies an archived retention payload against its SHA-256 checksum and
 * expected purged row IDs prior to irreversible database deletion (#3384).
 */
export function verifyRetentionArchivePayload(
  input: VerifyArchiveBeforePurgeInput,
): VerifyArchiveBeforePurgeResult {
  return verifyArchiveIntegrityBeforePurge(input);
}

/**
 * Atomically writes a gzipped retention archive AND verifies its SHA-256
 * checksum and record ID completeness before returning authorization (#3384).
 */
export async function writeVerifiedRetentionArchiveFile(
  params: WriteRetentionArchiveParams,
): Promise<{
  filePath: string;
  recordCount: number;
  bytes: number;
  sha256: string;
  verification: VerifyArchiveBeforePurgeResult;
} | null> {
  if (params.records.length === 0) {
    return null;
  }

  const archivedAt = params.archivedAt ?? new Date();
  const safePrefix = params.filePrefix.replace(/[^a-zA-Z0-9_-]/g, "-");
  const safeTs = archivedAt.toISOString().replace(/[:.]/g, "-");
  const batchSuffix =
    typeof params.batchIndex === "number" ? `-b${String(params.batchIndex).padStart(4, "0")}` : "";
  const nonce = crypto.randomBytes(3).toString("hex");
  const filename = `${safePrefix}-${safeTs}${batchSuffix}-${nonce}.jsonl.gz`;
  const filePath = path.join(params.archiveDir, filename);

  const entries = prepareArchiveEntries(params.records, archivedAt);
  const payload = serializeArchiveJsonl(entries);
  const sha256 = crypto.createHash("sha256").update(payload).digest("hex");
  const expectedRowIds = entries
    .map((e) => (typeof e.data.id === "string" ? e.data.id : ""))
    .filter(Boolean);

  const verification = verifyArchiveIntegrityBeforePurge({
    expectedRowIds,
    archivedPayload: payload,
    expectedSha256: sha256,
  });
  if (!verification.authorized) {
    throw new Error(verification.reason ?? "Retention archive verification failed before write");
  }

  const write = params.writer ?? defaultAtomicWriter;
  await write(filePath, payload);

  return {
    filePath,
    recordCount: entries.length,
    bytes: payload.byteLength,
    sha256,
    verification,
  };
}
