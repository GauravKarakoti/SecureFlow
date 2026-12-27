/**
 * Scan Cache Layer
 *
 * Deduplicates synchronize / force-push / empty rebase scan requests when the
 * normalized diff and active policy set have not changed.
 *
 * Before calling the LLM, look up the hash in a cache (Redis if available,
 * otherwise Prisma table `scanCache`) and reuse the stored findings.
 */

import { createHash } from "node:crypto";
import { z } from "zod";
import { SEVERITY_ORDER } from "@/lib/severity";
import { CONFIDENCE_LEVELS } from "@/lib/confidence";
import prisma from "@/lib/prisma";
import { redis } from "@/lib/redis";
import {
  buildPatchFromHunks,
  parseUnifiedPatch,
  renderNumberedLines,
  renderNumberedLinesWithContext,
  splitPatchIntoHunks,
  type ParsedHunk,
} from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { getPolicyVersion } from "@/lib/policies/policy-cache";
import {
  resolveContextLines,
  resolveScanTimeoutBudgetMs,
  resolveScanRequestTimeoutMs,
  type GateConfig,
} from "./gate-config";
import {
  SCANNER_PROMPT_VERSION,
  getScanModelChain,
  resolveDiffFileMaxChars,
  resolveDiffChunkMaxChars,
} from "./detection-limits";

export const DEFAULT_SCAN_CACHE_TTL_SECONDS = 86400; // 24 hours
export const SCAN_CACHE_PREFIX = "scan-cache:";
export const SCAN_HUNK_CACHE_PREFIX = "scan-cache:hunk:";
// Bump when built-in detection or prompt semantics change.
export const SCAN_DETECTOR_REVISION = "2";

export function scanDetectionConfig(config: Partial<GateConfig> = {}): unknown {
  // These options affect publication only, never raw detection results.
  const publicationKeys = new Set([
    "minCommentConfidence",
    "suggestions",
    "suggestedChanges",
    "inlineComments",
    "maxInlineComments",
    "breakglass",
    "override",
  ]);
  const detection = Object.fromEntries(
    Object.entries(config).filter(([key]) => !publicationKeys.has(key)),
  );
  return {
    gate: detection,
    models: getScanModelChain(),
    fileMaxChars: resolveDiffFileMaxChars(),
    chunkMaxChars: resolveDiffChunkMaxChars(),
    contextLines: resolveContextLines(config),
    timeoutBudgetMs: resolveScanTimeoutBudgetMs(config),
    requestTimeoutMs: resolveScanRequestTimeoutMs(config),
  };
}

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([key, entry]) => [key, canonical(entry)]),
    );
  }
  return value;
}

/**
 * Reads the scan cache TTL from SCAN_CACHE_TTL_SECONDS or LLM_CACHE_TTL_SECONDS.
 * Falls back to 24 hours (86400s) if unset, non-numeric, or not positive.
 */
export function getScanCacheTtlSeconds(
  env: Record<string, string | undefined> = process.env,
): number {
  const raw = env.SCAN_CACHE_TTL_SECONDS || env.LLM_CACHE_TTL_SECONDS;
  if (!raw) return DEFAULT_SCAN_CACHE_TTL_SECONDS;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : DEFAULT_SCAN_CACHE_TTL_SECONDS;
}

/**
 * Normalizes diff content across files.
 * Extracts numbered added/context lines via parseUnifiedPatch to eliminate
 * formatting or whitespace artifacts while preserving semantic diff content.
 */
export function normalizeDiff(files: FileChange[]): string {
  // Sort files deterministically by filename
  const sortedFiles = [...files].sort((a, b) => a.filename.localeCompare(b.filename));

  return sortedFiles
    .map((file) => {
      const parsed = parseUnifiedPatch(file.patch || "");
      const rendered = renderNumberedLines(parsed);
      return JSON.stringify({
        filename: file.filename,
        diff: rendered,
        content: file.content ?? null,
      });
    })
    .join("\n");
}

export interface CachePolicyInput {
  description?: string;
  id?: string;
  name?: string;
  severity?: string;
  isActive?: boolean;
  enabled?: boolean;
  [key: string]: unknown;
}

export interface ComputeScanCacheHashInput {
  tenantId?: string;
  files: FileChange[];
  activePolicies: CachePolicyInput[];
  policyVersion?: string;
  promptVersion?: string;
  customIgnores?: string[];
  customPlaceholders?: string[];
  policyScopes?: unknown[];
  detectionConfig?: unknown;
  detectorRevision?: string;
}

function isPolicyEnabled(policy: CachePolicyInput | null | undefined): boolean {
  if (!policy || typeof policy !== "object") return false;
  return policy.isActive !== false && policy.enabled !== false;
}

function normalizePoliciesForHash(activePolicies: readonly CachePolicyInput[] = []): string[] {
  return activePolicies
    .filter((policy) => isPolicyEnabled(policy))
    .map((policy) => JSON.stringify(canonical(policy)))
    .sort();
}

/**
 * Computes a deterministic SHA-256 hash of the normalized diff,
 * the active policy set, policy version, and scanner prompt version.
 */
export function computeScanCacheHash(input: ComputeScanCacheHashInput): string {
  const normalizedDiff = normalizeDiff(input.files);
  const normalizedPolicies = normalizePoliciesForHash(input.activePolicies);

  const payload = JSON.stringify({
    ...(input.tenantId ? { tenantId: input.tenantId } : {}),
    detectorRevision: input.detectorRevision ?? SCAN_DETECTOR_REVISION,
    promptVersion: input.promptVersion ?? SCANNER_PROMPT_VERSION,
    detectionConfig: canonical(input.detectionConfig ?? scanDetectionConfig()),
    diff: normalizedDiff,
    policies: normalizedPolicies,
    policyVersion: input.policyVersion ?? "1.0.0",
    customIgnores: (input.customIgnores || []).slice().sort(),
    customPlaceholders: (input.customPlaceholders || []).slice().sort(),
    policyScopes: canonical(input.policyScopes ?? null),
  });

  return createHash("sha256").update(payload).digest("hex");
}

export function scanCacheKey(hash: string): string {
  return `${SCAN_CACHE_PREFIX}${hash}`;
}

export function hunkCacheKey(hash: string): string {
  return `${SCAN_HUNK_CACHE_PREFIX}${hash}`;
}

/**
 * Normalizes a single file hunk deterministically (#2368).
 * When full file content is present, only the bounded context lines surrounding
 * this hunk are included so edits to unrelated hunks do not bust this hunk's cache.
 */
export function normalizeHunk(
  filename: string,
  hunk: ParsedHunk,
  content?: string | null,
  contextLines?: number,
): string {
  const rendered = renderNumberedLines(hunk.parsed);
  const hunkContext =
    typeof content === "string"
      ? renderNumberedLinesWithContext(hunk.parsed, {
          fullContent: content,
          contextLines,
          markContext: true,
        })
      : null;

  return JSON.stringify({
    filename,
    diff: rendered,
    context: hunkContext,
  });
}

export interface ComputeHunkCacheHashInput {
  tenantId?: string;
  filename: string;
  hunk: ParsedHunk;
  content?: string | null;
  contextLines?: number;
  activePolicies: CachePolicyInput[];
  policyVersion?: string;
  promptVersion?: string;
  customIgnores?: string[];
  customPlaceholders?: string[];
  policyScopes?: unknown[];
  detectionConfig?: unknown;
  detectorRevision?: string;
}

/**
 * Computes a deterministic SHA-256 hash for a single file hunk plus the active policy set,
 * policy version, detection config, and scanner prompt version (#2368).
 */
export function computeHunkCacheHash(input: ComputeHunkCacheHashInput): string {
  const detectionConfigObj =
    input.detectionConfig && typeof input.detectionConfig === "object"
      ? (input.detectionConfig as { contextLines?: number })
      : undefined;
  const resolvedContext = input.contextLines ?? detectionConfigObj?.contextLines;
  const normalizedHunk = normalizeHunk(input.filename, input.hunk, input.content, resolvedContext);
  const normalizedPolicies = normalizePoliciesForHash(input.activePolicies);

  const payload = JSON.stringify({
    kind: "hunk-v1",
    ...(input.tenantId ? { tenantId: input.tenantId } : {}),
    detectorRevision: input.detectorRevision ?? SCAN_DETECTOR_REVISION,
    promptVersion: input.promptVersion ?? SCANNER_PROMPT_VERSION,
    detectionConfig: canonical(input.detectionConfig ?? scanDetectionConfig()),
    hunk: normalizedHunk,
    policies: normalizedPolicies,
    policyVersion: input.policyVersion ?? "1.0.0",
    customIgnores: (input.customIgnores || []).slice().sort(),
    customPlaceholders: (input.customPlaceholders || []).slice().sort(),
    policyScopes: canonical(input.policyScopes ?? null),
  });

  return createHash("sha256").update(payload).digest("hex");
}

export interface StoredHunkHashRecord {
  filename: string;
  hunkIndex: number;
  hash: string;
  cacheKey: string;
  newStart: number;
  newCount: number;
  cacheHit: boolean;
}

export interface CachedScanData {
  findings: ScanFinding[];
  cachedAt: string;
}

const cachedFindingSchema = z
  .object({
    type: z.string(),
    severity: z.enum(SEVERITY_ORDER),
    description: z.string(),
    fileLocation: z.string(),
    codeSnippet: z.string(),
    lineStart: z.number().int().positive().optional(),
    lineEnd: z.number().int().positive().optional(),
    dynamicFingerprint: z.string().optional(),
    signatureVersion: z.string().optional(),
    matchedSignatures: z.array(z.string()).optional(),
    isZeroDay: z.boolean().optional(),
    language: z.string().optional(),
    framework: z.string().optional(),
    confidence: z.enum(CONFIDENCE_LEVELS).optional(),
    confidenceReason: z.string().optional(),
    remediation: z.string().optional(),
    fingerprint: z.string().optional(),
    cwe: z.string().optional(),
    verificationStatus: z.enum(["CONFIRMED", "REJECTED", "UNVERIFIED"]).optional(),
    verificationReason: z.string().optional(),
    verificationRawResponse: z.string().optional(),
    policyName: z.string().optional(),
    helpUrl: z.string().optional(),
    guidance: z.string().optional(),
  })
  .passthrough()
  .refine(
    (finding) => finding.lineEnd === undefined || finding.lineEnd >= (finding.lineStart ?? 1),
  );
const cachedFindingsSchema = z.array(cachedFindingSchema);

function parseCachedFindings(value: unknown): ScanFinding[] | null {
  const result = cachedFindingsSchema.safeParse(value);
  return result.success ? result.data : null;
}

async function readCacheEntry(
  key: string,
  logLabel: string,
  deps: { redisClient?: typeof redis; db?: typeof prisma } = {},
): Promise<ScanFinding[] | null> {
  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;
  const db = deps.db !== undefined ? deps.db : prisma;

  // 1. Try Redis
  if (redisClient) {
    try {
      const cached = await redisClient.get(key);
      if (cached) {
        const parsed = JSON.parse(cached) as CachedScanData | ScanFinding[];
        const findings = parseCachedFindings(Array.isArray(parsed) ? parsed : parsed?.findings);
        if (findings) return findings;
      }
    } catch (err) {
      console.warn(`[${logLabel}] Redis read failed, checking database fallback:`, err);
    }
  }

  // 2. Try Prisma fallback
  if (db && typeof db.scanCache?.findUnique === "function") {
    try {
      const record = await db.scanCache.findUnique({
        where: { cacheKey: key },
        select: { id: true, findingsJson: true, expiresAt: true },
      });

      if (record) {
        if (record.expiresAt && record.expiresAt.getTime() <= Date.now()) {
          // Match the observed snapshot so a concurrent upsert survives cleanup.
          db.scanCache
            .deleteMany({
              where: { id: record.id, cacheKey: key, expiresAt: record.expiresAt },
            })
            .catch(() => {});
          return null;
        }

        const findings = parseCachedFindings(JSON.parse(record.findingsJson));
        if (!findings) return null;

        db.scanCache
          .update({
            where: { cacheKey: key },
            data: {
              hitCount: { increment: 1 },
              lastAccessed: new Date(),
            },
          })
          .catch(() => {});

        return findings;
      }
    } catch (err) {
      console.warn(`[${logLabel}] Database read failed:`, err);
    }
  }

  return null;
}

async function writeCacheEntry(
  key: string,
  findings: ScanFinding[],
  ttlSeconds: number,
  logLabel: string,
  deps: { redisClient?: typeof redis; db?: typeof prisma } = {},
): Promise<void> {
  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;
  const db = deps.db !== undefined ? deps.db : prisma;
  const data: CachedScanData = {
    findings,
    cachedAt: new Date().toISOString(),
  };
  const serialized = JSON.stringify(data);
  const rawFindingsJson = JSON.stringify(findings);

  // 1. Write to Redis if available
  if (redisClient) {
    try {
      await redisClient.set(key, serialized, "EX", ttlSeconds);
    } catch (err) {
      console.warn(`[${logLabel}] Redis set failed:`, err);
    }
  }

  // 2. Write to Prisma ScanCache table
  if (db && typeof db.scanCache?.upsert === "function") {
    try {
      const expiresAt = new Date(Date.now() + ttlSeconds * 1000);
      await db.scanCache.upsert({
        where: { cacheKey: key },
        create: {
          cacheKey: key,
          findingsJson: rawFindingsJson,
          expiresAt,
          hitCount: 0,
          lastAccessed: new Date(),
        },
        update: {
          findingsJson: rawFindingsJson,
          expiresAt,
          lastAccessed: new Date(),
        },
      });
    } catch (err) {
      console.warn(`[${logLabel}] Database set failed:`, err);
    }
  }
}

/**
 * Attempt to retrieve cached findings by cache key.
 * Checks Redis first if configured; falls back to Prisma `ScanCache`.
 */
export async function getCachedScan(
  key: string,
  deps: { redisClient?: typeof redis; db?: typeof prisma } = {},
): Promise<ScanFinding[] | null> {
  return readCacheEntry(key, "SCAN_CACHE", deps);
}

/**
 * Store scan findings in cache (Redis and/or Prisma).
 */
export async function setCachedScan(
  key: string,
  findings: ScanFinding[],
  ttlSeconds: number = getScanCacheTtlSeconds(),
  deps: { redisClient?: typeof redis; db?: typeof prisma } = {},
): Promise<void> {
  return writeCacheEntry(key, findings, ttlSeconds, "SCAN_CACHE", deps);
}

/**
 * Retrieve cached findings for a single file hunk by hunk cache key (#2368).
 */
export async function getCachedHunk(
  key: string,
  deps: { redisClient?: typeof redis; db?: typeof prisma } = {},
): Promise<ScanFinding[] | null> {
  return readCacheEntry(key, "SCAN_HUNK_CACHE", deps);
}

/**
 * Store scan findings (including empty arrays for clean hunks) under a hunk cache key (#2368).
 */
export async function setCachedHunk(
  key: string,
  findings: ScanFinding[],
  ttlSeconds: number = getScanCacheTtlSeconds(),
  deps: { redisClient?: typeof redis; db?: typeof prisma } = {},
): Promise<void> {
  return writeCacheEntry(key, findings, ttlSeconds, "SCAN_HUNK_CACHE", deps);
}

export interface HunkHashDescriptor {
  file: FileChange;
  hunk: ParsedHunk;
  hash: string;
  cacheKey: string;
}

export interface BuildHunkHashesInput extends Omit<ComputeScanCacheHashInput, "files"> {
  files: FileChange[];
  resolvePoliciesForFile?: (filename: string) => CachePolicyInput[];
}

/**
 * Computes deterministic hunk descriptors and hash records across a set of file changes (#2368).
 */
export function buildHunkHashDescriptors(input: BuildHunkHashesInput): HunkHashDescriptor[] {
  const descriptors: HunkHashDescriptor[] = [];
  for (const file of input.files) {
    const hunks = splitPatchIntoHunks(file.patch || "");
    if (hunks.length === 0) continue;
    const filePolicies = input.resolvePoliciesForFile
      ? input.resolvePoliciesForFile(file.filename)
      : input.activePolicies;
    for (const hunk of hunks) {
      const hash = computeHunkCacheHash({
        ...(input.tenantId ? { tenantId: input.tenantId } : {}),
        filename: file.filename,
        hunk,
        content: file.content,
        activePolicies: filePolicies,
        policyVersion: input.policyVersion,
        promptVersion: input.promptVersion,
        customIgnores: input.customIgnores,
        customPlaceholders: input.customPlaceholders,
        policyScopes: input.policyScopes,
        detectionConfig: input.detectionConfig,
        detectorRevision: input.detectorRevision,
      });
      descriptors.push({
        file,
        hunk,
        hash,
        cacheKey: hunkCacheKey(hash),
      });
    }
  }
  return descriptors;
}

export interface PartitionHunkCacheResult {
  cachedFindings: ScanFinding[];
  cachedFiles: string[];
  uncachedFiles: FileChange[];
  missedHunksByFile: Map<string, HunkHashDescriptor[]>;
  hunkHashes: StoredHunkHashRecord[];
  totalHunks: number;
  cachedHunks: number;
  scannedHunks: number;
}

/**
 * Checks per-hunk cache for each file change and partitions the diff into
 * reusable cached findings vs. uncached hunks that still need LLM scanning (#2368).
 */
export async function partitionFileChangesByHunkCache(
  input: BuildHunkHashesInput,
  deps: {
    redisClient?: typeof redis;
    db?: typeof prisma;
    getHunk?: (key: string) => Promise<ScanFinding[] | null>;
  } = {},
): Promise<PartitionHunkCacheResult> {
  const descriptors = buildHunkHashDescriptors(input);
  const lookup = deps.getHunk ?? ((key: string) => getCachedHunk(key, deps));

  const hits = await Promise.all(
    descriptors.map(async (desc) => {
      try {
        return await lookup(desc.cacheKey);
      } catch {
        return null;
      }
    }),
  );

  const cachedFindings: ScanFinding[] = [];
  const hunkHashes: StoredHunkHashRecord[] = [];
  const fileStates = new Map<
    FileChange,
    { cachedCount: number; missedDescriptors: HunkHashDescriptor[] }
  >();

  let cachedHunks = 0;
  let scannedHunks = 0;

  descriptors.forEach((desc, idx) => {
    const hitFindings = hits[idx];
    const isHit = Array.isArray(hitFindings);

    let state = fileStates.get(desc.file);
    if (!state) {
      state = { cachedCount: 0, missedDescriptors: [] };
      fileStates.set(desc.file, state);
    }

    hunkHashes.push({
      filename: desc.file.filename,
      hunkIndex: desc.hunk.hunkIndex,
      hash: desc.hash,
      cacheKey: desc.cacheKey,
      newStart: desc.hunk.newStart,
      newCount: desc.hunk.newCount,
      cacheHit: isHit,
    });

    if (isHit) {
      cachedHunks += 1;
      state.cachedCount += 1;
      for (const finding of hitFindings) {
        cachedFindings.push({ ...finding });
      }
    } else {
      scannedHunks += 1;
      state.missedDescriptors.push(desc);
    }
  });

  const cachedFiles: string[] = [];
  const uncachedFiles: FileChange[] = [];
  const missedHunksByFile = new Map<string, HunkHashDescriptor[]>();

  for (const file of input.files) {
    const state = fileStates.get(file);
    if (!state) continue;

    if (state.missedDescriptors.length === 0) {
      cachedFiles.push(file.filename);
      continue;
    }

    const missedHunks = state.missedDescriptors.map((d) => d.hunk);
    const partialPatch = buildPatchFromHunks(file.patch || "", missedHunks);
    uncachedFiles.push({
      ...file,
      patch: partialPatch || file.patch || "",
    });
    missedHunksByFile.set(file.filename, state.missedDescriptors);
  }

  return {
    cachedFindings,
    cachedFiles,
    uncachedFiles,
    missedHunksByFile,
    hunkHashes,
    totalHunks: descriptors.length,
    cachedHunks,
    scannedHunks,
  };
}

/**
 * Attributes newly scanned findings for a file back to the uncached hunks that produced them (#2368).
 * Every uncached hunk receives an entry (empty array for clean hunks) so clean hunks are cached too.
 */
export function assignFindingsToHunks(
  fileFindings: readonly ScanFinding[],
  missedHunks: readonly ParsedHunk[],
): Map<number, ScanFinding[]> {
  const byHunk = new Map<number, ScanFinding[]>();
  for (const h of missedHunks) {
    byHunk.set(h.hunkIndex, []);
  }
  if (missedHunks.length === 0) return byHunk;

  for (const finding of fileFindings) {
    let matched: ParsedHunk | undefined;
    if (typeof finding.lineStart === "number") {
      matched = missedHunks.find((h) => {
        if (h.newStart <= 0) return false;
        const end = h.newStart + Math.max(h.newCount, 1) - 1;
        return finding.lineStart! >= h.newStart && finding.lineStart! <= end;
      });
      if (!matched) {
        let bestDist = Number.POSITIVE_INFINITY;
        for (const h of missedHunks) {
          const dist = Math.abs(h.newStart - finding.lineStart);
          if (dist < bestDist) {
            bestDist = dist;
            matched = h;
          }
        }
      }
    }
    const target = matched ?? missedHunks[0];
    byHunk.get(target.hunkIndex)!.push({ ...finding });
  }

  return byHunk;
}

/**
 * Explicitly invalidate a cache entry by key or delete all keys matching pattern in Redis.
 */
export async function invalidateScanCache(
  keyOrPattern?: string,
  deps: { redisClient?: typeof redis; db?: typeof prisma } = {},
): Promise<void> {
  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;
  const db = deps.db !== undefined ? deps.db : prisma;

  if (redisClient) {
    try {
      if (keyOrPattern && !keyOrPattern.includes("*")) {
        await redisClient.del(keyOrPattern);
      } else {
        const pattern = keyOrPattern || `${SCAN_CACHE_PREFIX}*`;
        const keys = await redisClient.keys(pattern);
        if (keys.length > 0) {
          await redisClient.del(...keys);
        }
      }
    } catch (err) {
      console.warn("[SCAN_CACHE] Redis invalidation failed:", err);
    }
  }

  if (db && typeof db.scanCache?.deleteMany === "function") {
    try {
      if (keyOrPattern && !keyOrPattern.includes("*")) {
        await db.scanCache.deleteMany({ where: { cacheKey: keyOrPattern } });
      } else {
        await db.scanCache.deleteMany();
      }
    } catch (err) {
      console.warn("[SCAN_CACHE] Database invalidation failed:", err);
    }
  }
}
