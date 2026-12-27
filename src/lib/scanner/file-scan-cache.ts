/**
 * Content-Addressed Per-File Scan Result Cache (#3275).
 *
 * Caches scan findings per unchanged file keyed by:
 *   - tenant scope (installationId / repositoryId / userId)
 *   - normalized file content hash (and normalized patch hash)
 *   - ruleset version (built-in rule revision + file-scoped active policies)
 *   - prompt version
 *   - relevant detection configuration
 *
 * Security & privacy invariants:
 *   - Entries are strictly tenant-scoped (hits are shared across PRs of the same
 *     installation, never across different installations or tenants).
 *   - Entries expire automatically (Redis EX + Postgres expiresAt).
 *   - Entries NEVER store raw source code, diffs, or unmasked secrets (`codeSnippet`
 *     is stripped before persisting and rehydrated in-memory on hit if needed).
 */

import { createHash } from "node:crypto";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { redis } from "@/lib/redis";
import { CONFIDENCE_LEVELS } from "@/lib/confidence";
import { SEVERITY_ORDER } from "@/lib/severity";
import { parseUnifiedPatch, renderNumberedLines } from "@/lib/armor/diff";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { SCANNER_PROMPT_VERSION } from "./detection-limits";
import {
  SCAN_DETECTOR_REVISION,
  getScanCacheTtlSeconds,
  scanDetectionConfig,
  type CachePolicyInput,
} from "./scan-cache";

export const FILE_SCAN_CACHE_PREFIX = "scan-cache:file:v1:";
export const DEFAULT_RULESET_VERSION = `rules-v${SCAN_DETECTOR_REVISION}`;

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => [k, canonicalize(v)]),
    );
  }
  return value;
}

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

function normalizePath(filename: string): string {
  return filename.replace(/\\/g, "/").replace(/^\.\//, "");
}

/**
 * Resolves a stable tenant identifier so cache hits are shared across pull requests
 * within the same installation while isolating separate tenants/installations.
 */
export function resolveCacheTenantId(input: {
  tenantId?: string | null;
  installationId?: string | number | null;
  repositoryId?: string | null;
  userId?: string | null;
}): string {
  const explicitTenant = input.tenantId?.trim();
  if (explicitTenant) return explicitTenant;

  if (
    input.installationId !== undefined &&
    input.installationId !== null &&
    String(input.installationId).trim() !== ""
  ) {
    return `inst:${String(input.installationId).trim()}`;
  }

  const repo = input.repositoryId?.trim();
  if (repo && repo !== "default-repo") return `repo:${repo}`;

  const user = input.userId?.trim();
  if (user) return `user:${user}`;

  return "default";
}

/**
 * Computes a deterministic SHA-256 content hash for a changed file.
 * Normalizes line endings so formatting/CRLF differences do not miss, and includes
 * normalized file content (when provided) and normalized diff lines.
 */
export function computeFileContentHash(
  file: Pick<FileChange, "filename" | "patch" | "content">,
): string {
  const normalizedFilename = normalizePath(file.filename);
  const normalizedContent =
    typeof file.content === "string" && file.content.length > 0
      ? file.content.replace(/\r\n?/g, "\n")
      : null;

  let normalizedPatch = "";
  if (file.patch && file.patch.trim().length > 0) {
    if (file.patch.includes("@@")) {
      normalizedPatch = renderNumberedLines(parseUnifiedPatch(file.patch));
    } else {
      normalizedPatch = file.patch.replace(/\r\n?/g, "\n");
    }
  }

  return sha256Hex(
    JSON.stringify({
      filename: normalizedFilename,
      content: normalizedContent,
      patch: normalizedContent ? null : normalizedPatch,
      patchFallback: normalizedPatch,
    }),
  );
}

/**
 * Computes the effective ruleset version hash from built-in rule revision,
 * policy version, active policies, and disabled rules. Changing a single rule
 * only alters hashes for files governed by that rule.
 */
export function computeRulesetVersionHash(input: {
  rulesetVersion?: string;
  policyVersion?: string;
  activePolicies?: readonly CachePolicyInput[];
  disabledRules?: readonly string[];
}): string {
  const enabledPolicies = (input.activePolicies ?? [])
    .filter((p) => p && p.isActive !== false && p.enabled !== false)
    .map((p) => canonicalize(p));
  enabledPolicies.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));

  const disabled = [...(input.disabledRules ?? [])]
    .map((d) => d.trim())
    .filter(Boolean)
    .sort();

  return sha256Hex(
    JSON.stringify({
      rulesetVersion: input.rulesetVersion ?? DEFAULT_RULESET_VERSION,
      policyVersion: input.policyVersion ?? "1.0.0",
      policies: enabledPolicies,
      disabledRules: disabled,
    }),
  );
}

export interface ComputeFileCacheKeyInput {
  tenantId: string;
  file: Pick<FileChange, "filename" | "patch" | "content">;
  rulesetVersion?: string;
  policyVersion?: string;
  promptVersion?: string;
  activePolicies?: readonly CachePolicyInput[];
  disabledRules?: readonly string[];
  customIgnores?: readonly string[];
  customPlaceholders?: readonly string[];
  policyScopes?: unknown;
  detectionConfig?: unknown;
  deterministicOnly?: boolean;
}

export interface FileCacheKeyDescriptor {
  cacheKey: string;
  tenantId: string;
  filename: string;
  fileContentHash: string;
  rulesetVersionHash: string;
  promptVersion: string;
}

/**
 * Computes a tenant-scoped, content-addressed cache key for one file.
 */
export function computeFileResultCacheKey(input: ComputeFileCacheKeyInput): FileCacheKeyDescriptor {
  const tenantId = input.tenantId.trim() || "default";
  const filename = normalizePath(input.file.filename);
  const fileContentHash = computeFileContentHash(input.file);
  const rulesetVersionHash = computeRulesetVersionHash({
    rulesetVersion: input.rulesetVersion,
    policyVersion: input.policyVersion,
    activePolicies: input.activePolicies,
    disabledRules: input.disabledRules,
  });
  const promptVersion = input.promptVersion ?? SCANNER_PROMPT_VERSION;

  const configDigest = sha256Hex(
    JSON.stringify({
      filename,
      fileContentHash,
      rulesetVersionHash,
      promptVersion,
      deterministicOnly: input.deterministicOnly === true,
      detectionConfig: canonicalize(input.detectionConfig ?? scanDetectionConfig()),
      customIgnores: [...(input.customIgnores ?? [])].sort(),
      customPlaceholders: [...(input.customPlaceholders ?? [])].sort(),
      policyScopes: canonicalize(input.policyScopes ?? null),
    }),
  );

  return {
    cacheKey: `${FILE_SCAN_CACHE_PREFIX}${tenantId}:${configDigest}`,
    tenantId,
    filename,
    fileContentHash,
    rulesetVersionHash,
    promptVersion,
  };
}

const sanitizedCachedFindingSchema = z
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
    policyName: z.string().optional(),
    helpUrl: z.string().optional(),
    guidance: z.string().optional(),
    promptVersion: z.string().optional(),
    isShadow: z.boolean().optional(),
    shadowPolicyId: z.string().optional(),
    shadowPolicyName: z.string().optional(),
    cachedNoRawCode: z.literal(true).optional(),
  })
  .passthrough();

const sanitizedFindingsArraySchema = z.array(sanitizedCachedFindingSchema);

/**
 * Strips raw code (`codeSnippet`, `verificationRawResponse`, etc.) and masks any
 * secret fragments before persisting findings into Redis or Postgres ScanCache (#3275).
 */
export function sanitizeFindingsForFileCache(findings: readonly ScanFinding[]): ScanFinding[] {
  return findings.map((f) => {
    const cleaned = { ...f } as Record<string, unknown>;
    delete cleaned.verificationRawResponse;
    delete cleaned.codeSnippet;
    return {
      ...(cleaned as Omit<ScanFinding, "codeSnippet">),
      description: maskFindingText(f.description || ""),
      ...(f.remediation ? { remediation: maskFindingText(f.remediation) } : {}),
      ...(f.confidenceReason ? { confidenceReason: maskFindingText(f.confidenceReason) } : {}),
      // Never store raw code lines in the cache entry
      codeSnippet: "",
      cachedNoRawCode: true,
    } as ScanFinding;
  });
}

function extractLineSnippetFromLiveFile(
  file: FileChange | undefined,
  lineStart: number | undefined,
): string {
  if (!file || typeof lineStart !== "number" || lineStart <= 0) return "";
  if (typeof file.content === "string" && file.content.length > 0) {
    const lines = file.content.replace(/\r\n?/g, "\n").split("\n");
    const line = lines[lineStart - 1];
    return typeof line === "string" ? maskFindingText(line.trim()) : "";
  }
  if (file.patch && file.patch.includes("@@")) {
    const parsed = parseUnifiedPatch(file.patch);
    for (const entry of parsed.lines) {
      if (entry.number === lineStart) {
        return maskFindingText(entry.content.trim());
      }
    }
  }
  return "";
}

/**
 * Rehydrates display snippets purely in memory from the live PR FileChange when
 * returning cached findings, keeping the backing cache completely free of raw code.
 */
export function rehydrateCachedFileFindings(
  cachedFindings: readonly ScanFinding[],
  liveFile?: FileChange,
): ScanFinding[] {
  return cachedFindings.map((f) => {
    const liveSnippet = extractLineSnippetFromLiveFile(liveFile, f.lineStart);
    return {
      ...f,
      codeSnippet: liveSnippet || f.codeSnippet || "",
    };
  });
}

export interface FileScanCacheDeps {
  redisClient?: typeof redis | null;
  db?: typeof prisma | null;
  memoryStore?: Map<string, { payload: string; tenantId: string; expiresAtMs: number }>;
  now?: () => number;
}

export interface StoredFileCacheEnvelope {
  tenantId: string;
  rulesetVersion: string;
  promptVersion: string;
  cachedAt: string;
  findings: ScanFinding[];
}

export function isCacheBackendConfigured(deps: FileScanCacheDeps = {}): boolean {
  if (deps.memoryStore) return true;
  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;
  if (redisClient) return true;
  const db = deps.db !== undefined ? deps.db : prisma;
  return Boolean(
    db &&
    typeof (db as any).scanCache?.findUnique === "function" &&
    typeof (db as any).scanCache?.upsert === "function",
  );
}

export async function getCachedFileScanResult(
  descriptor: FileCacheKeyDescriptor,
  deps: FileScanCacheDeps = {},
): Promise<ScanFinding[] | null> {
  const nowMs = deps.now ? deps.now() : Date.now();

  if (deps.memoryStore) {
    const item = deps.memoryStore.get(descriptor.cacheKey);
    if (!item) return null;
    if (item.tenantId !== descriptor.tenantId) return null;
    if (item.expiresAtMs <= nowMs) {
      deps.memoryStore.delete(descriptor.cacheKey);
      return null;
    }
    try {
      const parsed = JSON.parse(item.payload) as StoredFileCacheEnvelope;
      if (parsed.tenantId !== descriptor.tenantId) return null;
      const valid = sanitizedFindingsArraySchema.safeParse(parsed.findings);
      return valid.success ? (valid.data as ScanFinding[]) : null;
    } catch {
      return null;
    }
  }

  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;
  const db = deps.db !== undefined ? deps.db : prisma;

  if (redisClient) {
    try {
      const raw = await redisClient.get(descriptor.cacheKey);
      if (raw) {
        const parsed = JSON.parse(raw) as StoredFileCacheEnvelope;
        if (parsed.tenantId === descriptor.tenantId) {
          const valid = sanitizedFindingsArraySchema.safeParse(parsed.findings);
          if (valid.success) {
            return valid.data as ScanFinding[];
          }
        }
      }
    } catch {
      // Fallback to DB
    }
  }

  if (db && typeof (db as any).scanCache?.findUnique === "function") {
    try {
      const record = await (db as any).scanCache.findUnique({
        where: { cacheKey: descriptor.cacheKey },
        select: {
          id: true,
          tenantId: true,
          findingsJson: true,
          expiresAt: true,
        },
      });
      if (record) {
        const recordTenant = record.tenantId ?? "global";
        if (recordTenant !== descriptor.tenantId && recordTenant !== "global") {
          return null;
        }
        if (record.expiresAt && new Date(record.expiresAt).getTime() <= nowMs) {
          (db as any).scanCache
            .deleteMany?.({
              where: { id: record.id, cacheKey: descriptor.cacheKey },
            })
            ?.catch?.(() => {});
          return null;
        }
        const parsedJson = JSON.parse(record.findingsJson);
        const valid = sanitizedFindingsArraySchema.safeParse(parsedJson);
        if (!valid.success) return null;

        (db as any).scanCache
          .update?.({
            where: { cacheKey: descriptor.cacheKey },
            data: {
              hitCount: { increment: 1 },
              lastAccessed: new Date(nowMs),
            },
          })
          ?.catch?.(() => {});

        return valid.data as ScanFinding[];
      }
    } catch {
      return null;
    }
  }

  return null;
}

export async function setCachedFileScanResult(
  descriptor: FileCacheKeyDescriptor,
  findings: readonly ScanFinding[],
  options: { ttlSeconds?: number } = {},
  deps: FileScanCacheDeps = {},
): Promise<void> {
  const nowMs = deps.now ? deps.now() : Date.now();
  const ttlSeconds = options.ttlSeconds ?? getScanCacheTtlSeconds();
  const expiresAtMs = nowMs + ttlSeconds * 1000;
  const sanitizedFindings = sanitizeFindingsForFileCache(findings);

  const envelope: StoredFileCacheEnvelope = {
    tenantId: descriptor.tenantId,
    rulesetVersion: descriptor.rulesetVersionHash,
    promptVersion: descriptor.promptVersion,
    cachedAt: new Date(nowMs).toISOString(),
    findings: sanitizedFindings,
  };

  if (deps.memoryStore) {
    deps.memoryStore.set(descriptor.cacheKey, {
      payload: JSON.stringify(envelope),
      tenantId: descriptor.tenantId,
      expiresAtMs,
    });
    return;
  }

  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;
  const db = deps.db !== undefined ? deps.db : prisma;

  if (redisClient) {
    try {
      await redisClient.set(descriptor.cacheKey, JSON.stringify(envelope), "EX", ttlSeconds);
    } catch {
      // Non-fatal
    }
  }

  if (db && typeof (db as any).scanCache?.upsert === "function") {
    try {
      const expiresAt = new Date(expiresAtMs);
      const rawJson = JSON.stringify(sanitizedFindings);
      await (db as any).scanCache.upsert({
        where: { cacheKey: descriptor.cacheKey },
        create: {
          cacheKey: descriptor.cacheKey,
          tenantId: descriptor.tenantId,
          rulesetVersion: descriptor.rulesetVersionHash,
          promptVersion: descriptor.promptVersion,
          findingsJson: rawJson,
          expiresAt,
          hitCount: 0,
          lastAccessed: new Date(nowMs),
        },
        update: {
          tenantId: descriptor.tenantId,
          rulesetVersion: descriptor.rulesetVersionHash,
          promptVersion: descriptor.promptVersion,
          findingsJson: rawJson,
          expiresAt,
          lastAccessed: new Date(nowMs),
        },
      });
    } catch {
      // Non-fatal
    }
  }
}

export interface FileScanPartitionStats {
  totalFiles: number;
  cacheHits: number;
  cacheMisses: number;
  savedRuleEvaluations: number;
  savedAiCalls: number;
}

export interface PartitionFilesByCacheInput {
  tenantId: string;
  files: readonly FileChange[];
  rulesetVersion?: string;
  policyVersion?: string;
  promptVersion?: string;
  activePolicies?: readonly CachePolicyInput[];
  resolvePoliciesForFile?: (filename: string) => CachePolicyInput[];
  disabledRules?: readonly string[];
  resolveDisabledRulesForFile?: (filename: string) => readonly string[];
  customIgnores?: readonly string[];
  customPlaceholders?: readonly string[];
  policyScopes?: unknown;
  detectionConfig?: unknown;
  deterministicOnly?: boolean;
}

export interface PartitionFilesByCacheResult {
  cachedFindings: ScanFinding[];
  cachedFiles: FileChange[];
  uncachedFiles: FileChange[];
  descriptorsByFilename: Map<string, FileCacheKeyDescriptor>;
  stats: FileScanPartitionStats;
}

/**
 * Checks the tenant-scoped content cache for every file in a PR/push and partitions
 * files into cache-hit reuse vs. uncached files requiring rules + AI analysis (#3275).
 */
export async function partitionFilesByContentCache(
  input: PartitionFilesByCacheInput,
  deps: FileScanCacheDeps = {},
): Promise<PartitionFilesByCacheResult> {
  const descriptorsByFilename = new Map<string, FileCacheKeyDescriptor>();
  const cachedFindings: ScanFinding[] = [];
  const cachedFiles: FileChange[] = [];
  const uncachedFiles: FileChange[] = [];

  const descriptors = input.files.map((file) => {
    const filePolicies = input.resolvePoliciesForFile
      ? input.resolvePoliciesForFile(file.filename)
      : input.activePolicies;
    const fileDisabled = input.resolveDisabledRulesForFile
      ? input.resolveDisabledRulesForFile(file.filename)
      : input.disabledRules;

    const desc = computeFileResultCacheKey({
      tenantId: input.tenantId,
      file,
      rulesetVersion: input.rulesetVersion,
      policyVersion: input.policyVersion,
      promptVersion: input.promptVersion,
      activePolicies: filePolicies,
      disabledRules: fileDisabled,
      customIgnores: input.customIgnores,
      customPlaceholders: input.customPlaceholders,
      policyScopes: input.policyScopes,
      detectionConfig: input.detectionConfig,
      deterministicOnly: input.deterministicOnly,
    });
    descriptorsByFilename.set(file.filename, desc);
    return { file, desc };
  });

  const lookupResults = await Promise.all(
    descriptors.map(async ({ desc }) => getCachedFileScanResult(desc, deps)),
  );

  for (let i = 0; i < descriptors.length; i++) {
    const { file } = descriptors[i]!;
    const hitFindings = lookupResults[i];
    if (Array.isArray(hitFindings)) {
      cachedFiles.push(file);
      cachedFindings.push(...rehydrateCachedFileFindings(hitFindings, file));
    } else {
      uncachedFiles.push(file);
    }
  }

  return {
    cachedFindings,
    cachedFiles,
    uncachedFiles,
    descriptorsByFilename,
    stats: {
      totalFiles: input.files.length,
      cacheHits: cachedFiles.length,
      cacheMisses: uncachedFiles.length,
      savedRuleEvaluations: cachedFiles.length,
      savedAiCalls: input.deterministicOnly ? 0 : cachedFiles.length,
    },
  };
}

/**
 * Invalidates cached per-file entries strictly within a single tenant scope (#3275).
 */
export async function invalidateTenantFileScanCache(
  tenantId: string,
  deps: FileScanCacheDeps = {},
): Promise<void> {
  const cleanTenant = tenantId.trim() || "default";

  if (deps.memoryStore) {
    for (const [k, v] of deps.memoryStore.entries()) {
      if (v.tenantId === cleanTenant) {
        deps.memoryStore.delete(k);
      }
    }
  }

  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;
  if (redisClient) {
    try {
      const pattern = `${FILE_SCAN_CACHE_PREFIX}${cleanTenant}:*`;
      const keys = await redisClient.keys(pattern);
      if (keys.length > 0) {
        await redisClient.del(...keys);
      }
    } catch {
      // Non-fatal
    }
  }

  const db = deps.db !== undefined ? deps.db : prisma;
  if (db && typeof (db as any).scanCache?.deleteMany === "function") {
    try {
      await (db as any).scanCache.deleteMany({
        where: { tenantId: cleanTenant },
      });
    } catch {
      // Non-fatal
    }
  }
}
