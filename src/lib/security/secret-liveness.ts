import "server-only";

import crypto from "node:crypto";
import prisma from "@/lib/prisma";
import { redis } from "@/lib/redis";
import { logger } from "@/lib/logger";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { extractAddedLinesFromPatch } from "@/lib/armor/secret-detector";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export const SECRET_LIVENESS_PROVIDERS = [
  "github",
  "stripe",
  "slack",
  "npm",
  "openai",
  "huggingface",
] as const;

export type SecretLivenessProvider = (typeof SECRET_LIVENESS_PROVIDERS)[number];
export type SecretLivenessStatus = "active" | "inactive" | "unknown";

export const DEFAULT_LIVENESS_TIMEOUT_MS = 3000;
export const MAX_LIVENESS_TIMEOUT_MS = 10_000;
export const MIN_LIVENESS_TIMEOUT_MS = 500;
export const DEFAULT_LIVENESS_CACHE_TTL_SECONDS = 300;
export const MAX_LIVENESS_CACHE_TTL_SECONDS = 900;
export const DEFAULT_LIVENESS_RATE_LIMIT = 20;
export const DEFAULT_LIVENESS_RATE_WINDOW_SECONDS = 60;
export const MIN_LIVENESS_ACKNOWLEDGEMENT_LENGTH = 15;
export const REQUIRED_LIVENESS_ACKNOWLEDGEMENT_PHRASE = "ENABLE ACTIVE KEY VERIFICATION";

export interface ProviderEndpointSpec {
  provider: SecretLivenessProvider;
  host: string;
  url: string;
}

export const ALLOWLISTED_PROVIDER_ENDPOINTS: Record<SecretLivenessProvider, ProviderEndpointSpec> =
  {
    github: {
      provider: "github",
      host: "api.github.com",
      url: "https://api.github.com/user",
    },
    stripe: {
      provider: "stripe",
      host: "api.stripe.com",
      url: "https://api.stripe.com/v1/account",
    },
    slack: {
      provider: "slack",
      host: "slack.com",
      url: "https://slack.com/api/auth.test",
    },
    npm: {
      provider: "npm",
      host: "registry.npmjs.org",
      url: "https://registry.npmjs.org/-/whoami",
    },
    openai: {
      provider: "openai",
      host: "api.openai.com",
      url: "https://api.openai.com/v1/models",
    },
    huggingface: {
      provider: "huggingface",
      host: "huggingface.co",
      url: "https://huggingface.co/api/whoami-v2",
    },
  };

export const ALLOWLISTED_LIVENESS_HOSTS = new Set<string>(
  Object.values(ALLOWLISTED_PROVIDER_ENDPOINTS).map((spec) => spec.host),
);

export class SecretLivenessAcknowledgementError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SecretLivenessAcknowledgementError";
  }
}

export interface SecretLivenessInstallationConfig {
  installationId?: string;
  secretLivenessVerificationEnabled?: boolean | null;
  secretLivenessAcknowledgedBy?: string | null;
  secretLivenessAcknowledgedAt?: Date | string | null;
  secretLivenessAcknowledgedText?: string | null;
}

export interface SecretLivenessResult {
  provider: SecretLivenessProvider | string;
  status: SecretLivenessStatus;
  reason: string;
  checkedAt: string;
  cached: boolean;
  secretHashPrefix: string;
  httpStatus?: number;
}

export interface SecretLivenessCacheEntry {
  status: Exclude<SecretLivenessStatus, "unknown">;
  reason: string;
  checkedAt: string;
}

export interface SecretLivenessDeps {
  fetchFn?: typeof fetch;
  redisClient?: {
    get?: (key: string) => Promise<string | null>;
    set?: (key: string, value: string, mode: "EX", ttlSeconds: number) => Promise<unknown>;
    incr?: (key: string) => Promise<number>;
    expire?: (key: string, ttlSeconds: number) => Promise<unknown>;
  } | null;
  auditLogCreate?: (args: { data: unknown }) => Promise<unknown>;
  now?: () => Date;
  timeoutMs?: number;
  cacheTtlSeconds?: number;
  rateLimitMax?: number;
  rateLimitWindowSeconds?: number;
  endpointOverrideUrl?: string;
}

const MAX_MEMORY_CACHE_ENTRIES = 2000;
const memoryCache = new Map<string, { entry: SecretLivenessCacheEntry; expiresAtMs: number }>();
const memoryRateWindow = new Map<string, { count: number; resetAtMs: number }>();

/** Test seam for clearing in-memory cache and rate limits between tests. */
export function resetSecretLivenessMemoryState(): void {
  memoryCache.clear();
  memoryRateWindow.clear();
}

export function validateLivenessAcknowledgement(acknowledgementText?: string | null): string {
  const trimmed = typeof acknowledgementText === "string" ? acknowledgementText.trim() : "";
  if (trimmed.length < MIN_LIVENESS_ACKNOWLEDGEMENT_LENGTH) {
    throw new SecretLivenessAcknowledgementError(
      `Enabling active secret verification requires an explicit acknowledgement (at least ${MIN_LIVENESS_ACKNOWLEDGEMENT_LENGTH} characters, e.g. "${REQUIRED_LIVENESS_ACKNOWLEDGEMENT_PHRASE}").`,
    );
  }
  return trimmed;
}

export function isSecretLivenessEnabledForInstallation(
  config?: SecretLivenessInstallationConfig | null,
): boolean {
  if (!config) return false;
  return Boolean(
    config.secretLivenessVerificationEnabled === true && config.secretLivenessAcknowledgedAt,
  );
}

export function computeSecretLivenessHash(provider: string, rawSecret: string): string {
  return crypto
    .createHash("sha256")
    .update(`secureflow-liveness-v1:${provider}:${rawSecret}`, "utf8")
    .digest("hex");
}

export function validateAllowlistedProviderUrl(
  rawUrl: string,
  expectedHost?: string,
): { ok: true; url: URL } | { ok: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, reason: "host_not_allowlisted" };
  }

  if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
    return { ok: false, reason: "host_not_allowlisted" };
  }

  const host = parsed.hostname.toLowerCase();
  if (!ALLOWLISTED_LIVENESS_HOSTS.has(host)) {
    return { ok: false, reason: "host_not_allowlisted" };
  }
  if (expectedHost && host !== expectedHost.toLowerCase()) {
    return { ok: false, reason: "host_not_allowlisted" };
  }

  return { ok: true, url: parsed };
}

/**
 * Maps a raw secret token format to a supported read-only liveness provider,
 * returning null for unsupported providers or test/publishable prefixes.
 */
export function identifyLivenessProviderForSecret(
  rawSecret: string,
): SecretLivenessProvider | null {
  const secret = rawSecret.trim();
  if (!secret || secret.length < 16) return null;

  if (/^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$/.test(secret)) return "github";
  if (/^github_pat_[A-Za-z0-9_]{22,}$/.test(secret)) return "github";
  if (/^(?:sk|rk)_live_[0-9a-zA-Z]{16,}$/.test(secret)) return "stripe";
  if (/^xox[bpar]-[A-Za-z0-9-]{16,}$/.test(secret)) return "slack";
  if (/^npm_[A-Za-z0-9]{20,}$/.test(secret)) return "npm";
  if (/^hf_[A-Za-z0-9]{20,}$/.test(secret)) return "huggingface";
  if (/^sk-(?:proj-)?[A-Za-z0-9_-]{32,}$/.test(secret) && !secret.startsWith("sk_test_")) {
    return "openai";
  }

  return null;
}

const CANDIDATE_PATTERNS: readonly RegExp[] = [
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  /\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b/g,
  /\bxox[bpar]-[A-Za-z0-9-]{16,}\b/g,
  /\bnpm_[A-Za-z0-9]{20,}\b/g,
  /\bhf_[A-Za-z0-9]{20,}\b/g,
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g,
];

function extractProviderSecretsFromLine(
  line: string,
): Array<{ provider: SecretLivenessProvider; secret: string }> {
  const seen = new Set<string>();
  const matches: Array<{ provider: SecretLivenessProvider; secret: string }> = [];

  for (const regex of CANDIDATE_PATTERNS) {
    regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(line)) !== null) {
      const candidate = m[0];
      if (!candidate || seen.has(candidate)) continue;
      seen.add(candidate);
      const provider = identifyLivenessProviderForSecret(candidate);
      if (provider) {
        matches.push({ provider, secret: candidate });
      }
    }
  }
  return matches;
}

async function readCachedLivenessResult(
  cacheKey: string,
  deps: SecretLivenessDeps,
  nowMs: number,
): Promise<SecretLivenessCacheEntry | null> {
  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;
  if (redisClient && typeof redisClient.get === "function") {
    try {
      const raw = await redisClient.get(cacheKey);
      if (raw) {
        const parsed = JSON.parse(raw) as SecretLivenessCacheEntry;
        if (parsed && (parsed.status === "active" || parsed.status === "inactive")) {
          return parsed;
        }
      }
    } catch {
      // Fall back to bounded in-memory cache
    }
  }

  const mem = memoryCache.get(cacheKey);
  if (!mem) return null;
  if (mem.expiresAtMs <= nowMs) {
    memoryCache.delete(cacheKey);
    return null;
  }
  return mem.entry;
}

async function writeCachedLivenessResult(
  cacheKey: string,
  entry: SecretLivenessCacheEntry,
  ttlSeconds: number,
  deps: SecretLivenessDeps,
  nowMs: number,
): Promise<void> {
  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;
  if (redisClient && typeof redisClient.set === "function") {
    try {
      await redisClient.set(cacheKey, JSON.stringify(entry), "EX", ttlSeconds);
    } catch {
      // Fallback to in-memory cache below
    }
  }

  if (memoryCache.size >= MAX_MEMORY_CACHE_ENTRIES) {
    const oldestKey = memoryCache.keys().next().value;
    if (oldestKey) memoryCache.delete(oldestKey);
  }
  memoryCache.set(cacheKey, {
    entry,
    expiresAtMs: nowMs + ttlSeconds * 1000,
  });
}

async function consumeInstallationLivenessQuota(
  installationId: string,
  limit: number,
  windowSeconds: number,
  deps: SecretLivenessDeps,
  nowMs: number,
): Promise<boolean> {
  const key = `liveness:rate:inst:${installationId}`;
  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;

  if (
    redisClient &&
    typeof redisClient.incr === "function" &&
    typeof redisClient.expire === "function"
  ) {
    try {
      const count = await redisClient.incr(key);
      if (count === 1) {
        await redisClient.expire(key, windowSeconds);
      }
      return count <= limit;
    } catch {
      // Fallback to in-memory rate window
    }
  }

  const existing = memoryRateWindow.get(key);
  if (!existing || existing.resetAtMs <= nowMs) {
    memoryRateWindow.set(key, { count: 1, resetAtMs: nowMs + windowSeconds * 1000 });
    return true;
  }
  if (existing.count >= limit) {
    return false;
  }
  existing.count += 1;
  return true;
}

async function evaluateProviderResponse(
  provider: SecretLivenessProvider,
  response: Response,
): Promise<{ status: SecretLivenessStatus; reason: string; httpStatus: number }> {
  const httpStatus = response.status;

  if (provider === "slack") {
    if (httpStatus === 401) {
      return { status: "inactive", reason: "revoked_or_invalid", httpStatus };
    }
    if (httpStatus === 200) {
      try {
        const body = (await response.json()) as { ok?: boolean; error?: string };
        if (body?.ok === true) {
          return { status: "active", reason: "verified_active", httpStatus };
        }
        const errCode = typeof body?.error === "string" ? body.error : "";
        if (
          errCode === "invalid_auth" ||
          errCode === "token_revoked" ||
          errCode === "account_inactive" ||
          errCode === "not_authed"
        ) {
          return { status: "inactive", reason: "revoked_or_invalid", httpStatus };
        }
      } catch {
        return { status: "unknown", reason: "invalid_provider_response", httpStatus };
      }
    }
    return { status: "unknown", reason: `http_status_${httpStatus}`, httpStatus };
  }

  if (httpStatus === 200) {
    return { status: "active", reason: "verified_active", httpStatus };
  }
  if (httpStatus === 401) {
    return { status: "inactive", reason: "revoked_or_invalid", httpStatus };
  }
  if (httpStatus === 429) {
    return { status: "unknown", reason: "provider_rate_limited", httpStatus };
  }
  return { status: "unknown", reason: `http_status_${httpStatus}`, httpStatus };
}

async function recordLivenessAudit(
  deps: SecretLivenessDeps,
  params: {
    installationId: string;
    provider: string;
    status: SecretLivenessStatus;
    reason: string;
    cached: boolean;
    secretHashPrefix: string;
    repositoryId?: string;
    findingFingerprint?: string;
    actorUserId?: string;
  },
): Promise<void> {
  const createFn = deps.auditLogCreate ?? ((args) => prisma.auditLog.create(args as never));
  try {
    await createFn({
      data: sanitizeAuditLogInput({
        userId: params.actorUserId ?? null,
        action: "SECRET_LIVENESS_CHECKED",
        resource: `installation:${params.installationId}`,
        decision: params.status.toUpperCase(),
        metadata: {
          installationId: params.installationId,
          provider: params.provider,
          status: params.status,
          reason: params.reason,
          cached: params.cached,
          secretHashPrefix: params.secretHashPrefix,
          ...(params.repositoryId ? { repositoryId: params.repositoryId } : {}),
          ...(params.findingFingerprint ? { findingFingerprint: params.findingFingerprint } : {}),
        },
      }),
    });
  } catch {
    // Audit write failures are non-fatal but never leak the secret
    logger.warn("Failed to write secret liveness audit log entry", {
      installationId: params.installationId,
      provider: params.provider,
      status: params.status,
    });
  }
}

export interface VerifySecretLivenessInput {
  provider: SecretLivenessProvider | string;
  secret: string;
  installationId?: string;
  settings?: SecretLivenessInstallationConfig | null;
  repositoryId?: string;
  findingFingerprint?: string;
  actorUserId?: string;
}

/**
 * Performs an opt-in, minimal, read-only, rate-limited provider check on a leaked
 * credential, caching non-unknown verdicts briefly by SHA-256 hash and auditing
 * the outcome without ever logging or persisting the secret.
 */
export async function verifySecretLiveness(
  input: VerifySecretLivenessInput,
  deps: SecretLivenessDeps = {},
): Promise<SecretLivenessResult> {
  const now = deps.now ?? (() => new Date());
  const nowDate = now();
  const checkedAt = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  const installationId =
    (input.installationId ?? input.settings?.installationId ?? "default").trim() || "default";
  const providerKey = String(input.provider).trim().toLowerCase();
  const secretHash = computeSecretLivenessHash(providerKey, input.secret);
  const secretHashPrefix = secretHash.slice(0, 12);

  // 1. Default-off per-installation gate requiring explicit acknowledgement
  if (!isSecretLivenessEnabledForInstallation(input.settings)) {
    const reason =
      input.settings?.secretLivenessVerificationEnabled === true &&
      !input.settings?.secretLivenessAcknowledgedAt
        ? "missing_acknowledgement"
        : "opt_in_disabled";
    return {
      provider: providerKey,
      status: "unknown",
      reason,
      checkedAt,
      cached: false,
      secretHashPrefix,
    };
  }

  // 2. Allowlisted provider & endpoint host enforcement
  if (!(providerKey in ALLOWLISTED_PROVIDER_ENDPOINTS)) {
    await recordLivenessAudit(deps, {
      installationId,
      provider: providerKey,
      status: "unknown",
      reason: "unsupported_provider",
      cached: false,
      secretHashPrefix,
      repositoryId: input.repositoryId,
      findingFingerprint: input.findingFingerprint,
      actorUserId: input.actorUserId,
    });
    return {
      provider: providerKey,
      status: "unknown",
      reason: "unsupported_provider",
      checkedAt,
      cached: false,
      secretHashPrefix,
    };
  }

  const spec = ALLOWLISTED_PROVIDER_ENDPOINTS[providerKey as SecretLivenessProvider];
  const candidateUrl = deps.endpointOverrideUrl ?? spec.url;
  const hostCheck = validateAllowlistedProviderUrl(
    candidateUrl,
    deps.endpointOverrideUrl ? undefined : spec.host,
  );
  if (!hostCheck.ok) {
    await recordLivenessAudit(deps, {
      installationId,
      provider: spec.provider,
      status: "unknown",
      reason: hostCheck.reason,
      cached: false,
      secretHashPrefix,
      repositoryId: input.repositoryId,
      findingFingerprint: input.findingFingerprint,
      actorUserId: input.actorUserId,
    });
    return {
      provider: spec.provider,
      status: "unknown",
      reason: hostCheck.reason,
      checkedAt,
      cached: false,
      secretHashPrefix,
    };
  }

  // 3. Short-lived hash cache lookup (keyed by installationId + provider + SHA-256 hash)
  const ttlSeconds = Math.min(
    MAX_LIVENESS_CACHE_TTL_SECONDS,
    Math.max(30, Math.floor(deps.cacheTtlSeconds ?? DEFAULT_LIVENESS_CACHE_TTL_SECONDS)),
  );
  const cacheKey = `liveness:cache:v1:${installationId}:${spec.provider}:${secretHash}`;
  const cached = await readCachedLivenessResult(cacheKey, deps, nowMs);
  if (cached) {
    await recordLivenessAudit(deps, {
      installationId,
      provider: spec.provider,
      status: cached.status,
      reason: cached.reason,
      cached: true,
      secretHashPrefix,
      repositoryId: input.repositoryId,
      findingFingerprint: input.findingFingerprint,
      actorUserId: input.actorUserId,
    });
    return {
      provider: spec.provider,
      status: cached.status,
      reason: cached.reason,
      checkedAt: cached.checkedAt,
      cached: true,
      secretHashPrefix,
    };
  }

  // 4. Per-installation rate limit
  const rateLimitMax = Math.max(1, Math.floor(deps.rateLimitMax ?? DEFAULT_LIVENESS_RATE_LIMIT));
  const rateWindowSeconds = Math.max(
    1,
    Math.floor(deps.rateLimitWindowSeconds ?? DEFAULT_LIVENESS_RATE_WINDOW_SECONDS),
  );
  const withinQuota = await consumeInstallationLivenessQuota(
    installationId,
    rateLimitMax,
    rateWindowSeconds,
    deps,
    nowMs,
  );
  if (!withinQuota) {
    await recordLivenessAudit(deps, {
      installationId,
      provider: spec.provider,
      status: "unknown",
      reason: "rate_limited",
      cached: false,
      secretHashPrefix,
      repositoryId: input.repositoryId,
      findingFingerprint: input.findingFingerprint,
      actorUserId: input.actorUserId,
    });
    return {
      provider: spec.provider,
      status: "unknown",
      reason: "rate_limited",
      checkedAt,
      cached: false,
      secretHashPrefix,
    };
  }

  // 5. Minimal read-only GET request with strict timeout and no redirects
  const timeoutMs = Math.min(
    MAX_LIVENESS_TIMEOUT_MS,
    Math.max(MIN_LIVENESS_TIMEOUT_MS, Math.floor(deps.timeoutMs ?? DEFAULT_LIVENESS_TIMEOUT_MS)),
  );
  const fetchFn = deps.fetchFn ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let status: SecretLivenessStatus = "unknown";
  let reason = "provider_unavailable";
  let httpStatus: number | undefined;

  try {
    const response = await fetchFn(hostCheck.url.toString(), {
      method: "GET",
      headers: {
        Authorization: `Bearer ${input.secret}`,
        Accept: "application/json",
        "User-Agent": "SecureFlow-Liveness-Verifier/1.0",
      },
      redirect: "error",
      signal: controller.signal,
    });
    const evaluated = await evaluateProviderResponse(spec.provider, response);
    status = evaluated.status;
    reason = evaluated.reason;
    httpStatus = evaluated.httpStatus;
  } catch (err) {
    const isAbort =
      (err instanceof Error && err.name === "AbortError") || controller.signal.aborted;
    status = "unknown";
    reason = isAbort ? "timeout" : "provider_unavailable";
  } finally {
    clearTimeout(timer);
  }

  if (status === "active" || status === "inactive") {
    await writeCachedLivenessResult(
      cacheKey,
      { status, reason, checkedAt },
      ttlSeconds,
      deps,
      nowMs,
    );
  }

  await recordLivenessAudit(deps, {
    installationId,
    provider: spec.provider,
    status,
    reason,
    cached: false,
    secretHashPrefix,
    repositoryId: input.repositoryId,
    findingFingerprint: input.findingFingerprint,
    actorUserId: input.actorUserId,
  });

  logger.info("Completed read-only secret liveness verification", {
    installationId,
    provider: spec.provider,
    status,
    reason,
    cached: false,
    secretHashPrefix,
  });

  return {
    provider: spec.provider,
    status,
    reason,
    checkedAt,
    cached: false,
    secretHashPrefix,
    ...(httpStatus !== undefined ? { httpStatus } : {}),
  };
}

/**
 * When opt-in verification is enabled & acknowledged for the installation, inspects
 * added lines of files with Secret findings in-memory, verifies supported provider
 * tokens, sets `livenessStatus`/`livenessCheckedAt`, and adjusts urgency (`CRITICAL`
 * for active keys, `LOW` for verified revoked/inactive keys) without retaining raw secrets.
 */
export async function enrichFindingsWithSecretLiveness<T extends ScanFinding>(
  findings: readonly T[],
  fileChanges: readonly FileChange[],
  options: {
    installationId?: string;
    settings?: SecretLivenessInstallationConfig | null;
    repositoryId?: string;
    deps?: SecretLivenessDeps;
  } = {},
): Promise<{ findings: T[]; checkedCount: number }> {
  if (!isSecretLivenessEnabledForInstallation(options.settings) || findings.length === 0) {
    return { findings: [...findings], checkedCount: 0 };
  }

  const fileByPath = new Map<string, FileChange>();
  for (const file of fileChanges) {
    fileByPath.set(file.filename, file);
  }

  const enriched: T[] = [];
  let checkedCount = 0;

  for (const finding of findings) {
    const isSecretFinding = finding.type.toLowerCase() === "secret";
    if (!isSecretFinding) {
      enriched.push(finding);
      continue;
    }

    const file = fileByPath.get(finding.fileLocation);
    if (!file?.patch) {
      enriched.push(finding);
      continue;
    }

    const added = extractAddedLinesFromPatch(file.patch);
    const matchingLines =
      typeof finding.lineStart === "number"
        ? added.filter((l) => l.number === finding.lineStart)
        : added;

    const candidates: Array<{ provider: SecretLivenessProvider; secret: string }> = [];
    for (const line of matchingLines) {
      candidates.push(...extractProviderSecretsFromLine(line.content));
    }

    if (candidates.length === 0) {
      enriched.push(finding);
      continue;
    }

    // Verify the first matched provider credential for this finding (multiple findings handle distinct lines)
    let chosenResult: SecretLivenessResult | null = null;
    for (const candidate of candidates) {
      const res = await verifySecretLiveness(
        {
          provider: candidate.provider,
          secret: candidate.secret,
          installationId: options.installationId,
          settings: options.settings,
          repositoryId: options.repositoryId,
          findingFingerprint: finding.fingerprint ?? finding.dynamicFingerprint,
        },
        options.deps,
      );
      checkedCount += 1;
      chosenResult = res;
      if (res.status === "active") break;
    }

    if (!chosenResult) {
      enriched.push(finding);
      continue;
    }

    let nextSeverity = finding.severity;
    let nextReason = finding.confidenceReason ?? "";
    if (chosenResult.status === "active") {
      nextSeverity = "CRITICAL";
      nextReason = `${nextReason ? `${nextReason} ` : ""}[Liveness: ACTIVE ${chosenResult.provider} key verified]`;
    } else if (chosenResult.status === "inactive") {
      nextSeverity = "LOW";
      nextReason = `${nextReason ? `${nextReason} ` : ""}[Liveness: inactive/revoked ${chosenResult.provider} key verified]`;
    } else {
      nextReason = `${nextReason ? `${nextReason} ` : ""}[Liveness: unknown (${chosenResult.reason})]`;
    }

    enriched.push({
      ...finding,
      severity: nextSeverity,
      confidenceReason: nextReason.trim(),
      livenessStatus: chosenResult.status,
      livenessCheckedAt: chosenResult.checkedAt,
    });
  }

  return { findings: enriched, checkedCount };
}
