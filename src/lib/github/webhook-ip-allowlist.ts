import { logger } from "@/lib/logger";
import { redis, redisCircuitBreaker } from "@/lib/redis";
import {
  getClientIp,
  normalizeIp,
  parseTrustedProxies,
  resolveHopCount,
  UNKNOWN_CLIENT_IP,
  type ClientIpOptions,
} from "@/lib/client-ip";
import {
  isWebhookSourceIpInCidrs,
  validateCidrAllowlistEntries,
  type CidrAllowlistAuditResult,
} from "./cidr-throttle-guard";

export const DEFAULT_GITHUB_META_URL = "https://api.github.com/meta";
export const DEFAULT_REFRESH_INTERVAL_SECONDS = 3600; // 1 hour
export const MIN_REFRESH_INTERVAL_SECONDS = 60;
export const DEFAULT_FETCH_TIMEOUT_MS = 5000;
export const REDIS_ALLOWLIST_CACHE_KEY = "github:webhook:ip-allowlist";
export const REDIS_ALLOWLIST_STALE_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days last-good retention

export type ParsedCidr =
  | { family: 4; raw: string; network: number; mask: number }
  | { family: 6; raw: string; network: bigint; mask: bigint };

interface AllowlistCacheEntry {
  cidrs: string[];
  parsed: ParsedCidr[];
  fetchedAt: number;
  expiresAt: number;
}

export interface AllowlistLoadResult {
  cidrs: string[];
  parsed: ParsedCidr[];
  source: "memory" | "fresh" | "redis" | "stale-cache" | "unavailable";
}

export interface WebhookSourceIpCheckResult {
  allowed: boolean;
  enabled: boolean;
  clientIp: string | null;
  matchedCidr?: string;
  source: AllowlistLoadResult["source"] | "disabled";
  reason:
    | "disabled"
    | "matched"
    | "fail_open_no_cache"
    | "untrusted_or_unknown_client_ip"
    | "ip_not_in_allowlist";
}

export interface WebhookIpAllowlistOptions extends ClientIpOptions {
  /** Direct socket peer IP when running without forwarding proxies (hopCount === 0). */
  directIp?: string | null;
  metaUrl?: string;
  refreshIntervalMs?: number;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
  now?: () => number;
  /** Whether startWebhookIpAllowlistScheduler triggers an immediate background refresh (default: true). */
  eagerRefresh?: boolean;
}

const IPV4_MAPPED_PREFIX = BigInt(0xffff) << BigInt(32);
const IPV6_ALL_ONES = (BigInt(1) << BigInt(128)) - BigInt(1);

let memoryCache: AllowlistCacheEntry | null = null;
let inflightRefresh: Promise<AllowlistCacheEntry | null> | null = null;
let schedulerTimer: ReturnType<typeof setInterval> | null = null;

/** Reset module cache & scheduler state (intended for unit tests). */
export function _resetWebhookIpAllowlistForTest(): void {
  memoryCache = null;
  inflightRefresh = null;
  stopWebhookIpAllowlistScheduler();
}

export function isWebhookIpAllowlistEnabled(
  rawValue: string | undefined = process.env.GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED,
): boolean {
  if (!rawValue) return false;
  const normalized = rawValue.trim().toLowerCase();
  return normalized === "true" || normalized === "1" || normalized === "yes";
}

export function resolveRefreshIntervalMs(
  rawSeconds: string | undefined = process.env.GITHUB_WEBHOOK_IP_REFRESH_INTERVAL_SECONDS,
): number {
  if (!rawSeconds || rawSeconds.trim() === "") {
    return DEFAULT_REFRESH_INTERVAL_SECONDS * 1000;
  }
  const parsed = Number(rawSeconds.trim());
  if (!Number.isInteger(parsed) || parsed < MIN_REFRESH_INTERVAL_SECONDS) {
    return DEFAULT_REFRESH_INTERVAL_SECONDS * 1000;
  }
  return parsed * 1000;
}

function resolveMetaUrl(override?: string): string {
  const candidate = override ?? process.env.GITHUB_WEBHOOK_META_URL;
  if (candidate && candidate.trim() !== "") {
    return candidate.trim();
  }
  return DEFAULT_GITHUB_META_URL;
}

function parseIpv4ToInt(ip: string): number | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!match) return null;

  let acc = 0;
  for (let i = 1; i <= 4; i++) {
    const part = match[i];
    if (part.length > 1 && part.startsWith("0")) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    acc = (acc << 8) + octet;
  }
  return acc >>> 0;
}

/**
 * Parse any valid IPv6 literal (compressed `::`, leading/trailing `::`, or
 * IPv4-embedded suffix such as `::ffff:192.30.252.1`) into an unsigned 128-bit BigInt.
 */
export function parseIpv6ToBigInt(rawIp: string): bigint | null {
  let value = rawIp.trim();
  if (!value) return null;

  if (value.startsWith("[")) {
    const close = value.indexOf("]");
    if (close === -1) return null;
    value = value.slice(1, close);
  }
  const zoneIdx = value.indexOf("%");
  if (zoneIdx !== -1) value = value.slice(0, zoneIdx);

  if (!value.includes(":")) return null;
  const doubleColonParts = value.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (side === "") return [];
    const tokens = side.split(":");
    const hextets: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (!token) return null;
      if (token.includes(".")) {
        if (!allowIpv4Tail || i !== tokens.length - 1) return null;
        const ipv4 = parseIpv4ToInt(token);
        if (ipv4 === null) return null;
        hextets.push((ipv4 >>> 16) & 0xffff, ipv4 & 0xffff);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(token)) return null;
        hextets.push(parseInt(token, 16));
      }
    }
    return hextets;
  };

  let groups: number[] = [];
  if (doubleColonParts.length === 2) {
    const left = parseSide(doubleColonParts[0], false);
    const right = parseSide(doubleColonParts[1], true);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array<number>(missing).fill(0), ...right];
  } else {
    const full = parseSide(value, true);
    if (!full || full.length !== 8) return null;
    groups = full;
  }

  let acc = BigInt(0);
  for (const h of groups) {
    acc = (acc << BigInt(16)) | BigInt(h);
  }
  return acc;
}

/**
 * Parse a single IPv4 or IPv6 CIDR (or bare IP address -> `/32` or `/128`).
 */
export function parseCidr(raw: string): ParsedCidr | null {
  if (typeof raw !== "string") return null;
  const token = raw.trim();
  if (!token) return null;

  const slash = token.indexOf("/");
  const addrPart = slash === -1 ? token : token.slice(0, slash);
  const prefixPart = slash === -1 ? null : token.slice(slash + 1);

  if (!addrPart) return null;

  if (!addrPart.includes(":")) {
    const ipv4 = parseIpv4ToInt(addrPart);
    if (ipv4 === null) return null;
    const prefix = prefixPart === null ? 32 : Number(prefixPart);
    if (prefixPart !== null && (!/^\d+$/.test(prefixPart) || prefix < 0 || prefix > 32)) {
      return null;
    }
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return {
      family: 4,
      raw: `${addrPart}/${prefix}`,
      network: (ipv4 & mask) >>> 0,
      mask,
    };
  }

  const ipv6 = parseIpv6ToBigInt(addrPart);
  if (ipv6 === null) return null;
  const prefix = prefixPart === null ? 128 : Number(prefixPart);
  if (prefixPart !== null && (!/^\d+$/.test(prefixPart) || prefix < 0 || prefix > 128)) {
    return null;
  }
  const mask =
    prefix === 0 ? BigInt(0) : IPV6_ALL_ONES ^ ((BigInt(1) << BigInt(128 - prefix)) - BigInt(1));
  return {
    family: 6,
    raw: `${addrPart.toLowerCase()}/${prefix}`,
    network: ipv6 & mask,
    mask,
  };
}

/**
 * Check if a client IP falls inside any parsed IPv4 or IPv6 CIDR range.
 * Transparently handles IPv4-mapped IPv6 forms (`::ffff:x.x.x.x`).
 */
export function matchIpAgainstCidrs(ip: string, cidrs: ParsedCidr[]): ParsedCidr | null {
  const normalized = normalizeIp(ip);
  if (!normalized || cidrs.length === 0) return null;

  const ipv4Direct = !normalized.includes(":") ? parseIpv4ToInt(normalized) : null;
  const ipv6Direct = normalized.includes(":") ? parseIpv6ToBigInt(normalized) : null;

  const ipv4Candidates: number[] = [];
  const ipv6Candidates: bigint[] = [];

  if (ipv4Direct !== null) {
    ipv4Candidates.push(ipv4Direct);
    ipv6Candidates.push(IPV4_MAPPED_PREFIX | BigInt(ipv4Direct));
  } else if (ipv6Direct !== null) {
    ipv6Candidates.push(ipv6Direct);
    if (ipv6Direct >> BigInt(32) === BigInt(0xffff)) {
      ipv4Candidates.push(Number(ipv6Direct & BigInt(0xffffffff)));
    }
  }

  for (const cidr of cidrs) {
    if (cidr.family === 4) {
      for (const candidate4 of ipv4Candidates) {
        if ((candidate4 & cidr.mask) >>> 0 === cidr.network) return cidr;
      }
    } else {
      for (const candidate6 of ipv6Candidates) {
        if ((candidate6 & cidr.mask) === cidr.network) return cidr;
      }
    }
  }

  return null;
}

export function isIpInAllowlist(ip: string, cidrs: ParsedCidr[]): boolean {
  return matchIpAgainstCidrs(ip, cidrs) !== null;
}

/**
 * Extract valid `hooks` CIDRs from a GitHub `/meta` payload.
 */
export function parseGithubMetaHooks(payload: unknown): {
  cidrs: string[];
  parsed: ParsedCidr[];
} {
  if (!payload || typeof payload !== "object") {
    return { cidrs: [], parsed: [] };
  }
  const hooks = (payload as { hooks?: unknown }).hooks;
  if (!Array.isArray(hooks)) {
    return { cidrs: [], parsed: [] };
  }

  const seen = new Set<string>();
  const cidrs: string[] = [];
  const parsed: ParsedCidr[] = [];

  for (const item of hooks) {
    if (typeof item !== "string") continue;
    const entry = parseCidr(item);
    if (!entry || seen.has(entry.raw)) continue;
    seen.add(entry.raw);
    cidrs.push(entry.raw);
    parsed.push(entry);
  }

  return { cidrs, parsed };
}

async function readRedisCache(refreshIntervalMs: number): Promise<AllowlistCacheEntry | null> {
  if (!redis || typeof (redis as { get?: unknown }).get !== "function") return null;

  try {
    const raw = await redisCircuitBreaker.execute(async () => {
      return await (redis as { get: (k: string) => Promise<string | null> }).get(
        REDIS_ALLOWLIST_CACHE_KEY,
      );
    });
    if (!raw) return null;

    const decoded = JSON.parse(raw) as { cidrs?: unknown; fetchedAt?: unknown };
    if (!Array.isArray(decoded.cidrs) || typeof decoded.fetchedAt !== "number") return null;

    const { cidrs, parsed } = parseGithubMetaHooks({ hooks: decoded.cidrs });
    if (parsed.length === 0) return null;

    return {
      cidrs,
      parsed,
      fetchedAt: decoded.fetchedAt,
      expiresAt: decoded.fetchedAt + refreshIntervalMs,
    };
  } catch (err) {
    logger.warn("[WebhookIpAllowlist] Failed to read cached allowlist from Redis", {
      error: err instanceof Error ? err.message : String(err),
    });
    return null;
  }
}

async function writeRedisCache(cidrs: string[], fetchedAt: number): Promise<void> {
  if (!redis || typeof (redis as { set?: unknown }).set !== "function") return;

  try {
    await redisCircuitBreaker.execute(async () => {
      await (
        redis as {
          set: (k: string, v: string, mode: string, ttl: number) => Promise<unknown>;
        }
      ).set(
        REDIS_ALLOWLIST_CACHE_KEY,
        JSON.stringify({ cidrs, fetchedAt }),
        "EX",
        REDIS_ALLOWLIST_STALE_TTL_SECONDS,
      );
    });
  } catch (err) {
    logger.warn("[WebhookIpAllowlist] Failed to persist allowlist cache to Redis", {
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

/**
 * Fetch GitHub's webhook CIDR list from the `/meta` endpoint, updating in-memory
 * and Redis caches on success. Retains any existing `memoryCache` on failure.
 */
export async function refreshWebhookIpAllowlist(
  options: WebhookIpAllowlistOptions = {},
): Promise<AllowlistCacheEntry | null> {
  if (inflightRefresh) {
    return inflightRefresh;
  }

  const now = (options.now ?? Date.now)();
  const metaUrl = resolveMetaUrl(options.metaUrl);
  const refreshIntervalMs = options.refreshIntervalMs ?? resolveRefreshIntervalMs();
  const timeoutMs = options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const fetchFn = options.fetchFn ?? fetch;

  inflightRefresh = (async () => {
    try {
      const response = await fetchFn(metaUrl, {
        headers: {
          Accept: "application/vnd.github+json",
          "User-Agent": "SecureFlow-Webhook-Guard",
        },
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status} ${response.statusText}`.trim());
      }

      const json: unknown = await response.json();
      const { cidrs, parsed } = parseGithubMetaHooks(json);
      if (parsed.length === 0) {
        throw new Error("GitHub meta response contained no valid webhook IP ranges");
      }

      const entry: AllowlistCacheEntry = {
        cidrs,
        parsed,
        fetchedAt: now,
        expiresAt: now + refreshIntervalMs,
      };
      memoryCache = entry;
      await writeRedisCache(cidrs, now);
      return entry;
    } catch (err) {
      logger.warn("[WebhookIpAllowlist] Failed to fetch GitHub meta webhook IP ranges", {
        metaUrl,
        hasLastGoodCache: Boolean(memoryCache),
        error: err instanceof Error ? err.message : String(err),
      });
      return memoryCache;
    } finally {
      inflightRefresh = null;
    }
  })();

  return inflightRefresh;
}

/**
 * Load active webhook IP ranges from memory, Redis, or GitHub `/meta`, falling
 * back to the last-known-good cached list when refreshes fail.
 */
export async function getWebhookIpAllowlist(
  options: WebhookIpAllowlistOptions = {},
): Promise<AllowlistLoadResult> {
  const now = (options.now ?? Date.now)();
  const refreshIntervalMs = options.refreshIntervalMs ?? resolveRefreshIntervalMs();

  if (memoryCache && now < memoryCache.expiresAt) {
    return {
      cidrs: memoryCache.cidrs,
      parsed: memoryCache.parsed,
      source: "memory",
    };
  }

  if (!memoryCache) {
    const fromRedis = await readRedisCache(refreshIntervalMs);
    if (fromRedis) {
      memoryCache = fromRedis;
      if (now < fromRedis.expiresAt) {
        return {
          cidrs: fromRedis.cidrs,
          parsed: fromRedis.parsed,
          source: "redis",
        };
      }
    }
  }

  const previousCache = memoryCache;
  const refreshed = await refreshWebhookIpAllowlist(options);

  if (refreshed && refreshed !== previousCache) {
    return {
      cidrs: refreshed.cidrs,
      parsed: refreshed.parsed,
      source: "fresh",
    };
  }

  if (previousCache && previousCache.parsed.length > 0) {
    return {
      cidrs: previousCache.cidrs,
      parsed: previousCache.parsed,
      source: "stale-cache",
    };
  }

  return {
    cidrs: [],
    parsed: [],
    source: "unavailable",
  };
}

/**
 * Start a background interval that refreshes GitHub webhook IP ranges on a schedule.
 * Safe to invoke multiple times; returns a stop handle.
 */
export function startWebhookIpAllowlistScheduler(
  options: WebhookIpAllowlistOptions = {},
): () => void {
  if (schedulerTimer) {
    return stopWebhookIpAllowlistScheduler;
  }

  const refreshIntervalMs = options.refreshIntervalMs ?? resolveRefreshIntervalMs();

  // Warm cache asynchronously on startup without blocking request boot unless caller handles first load directly.
  if (options.eagerRefresh !== false) {
    void refreshWebhookIpAllowlist(options).catch(() => {});
  }

  schedulerTimer = setInterval(() => {
    void refreshWebhookIpAllowlist(options).catch(() => {});
  }, refreshIntervalMs);

  if (typeof (schedulerTimer as { unref?: () => void }).unref === "function") {
    (schedulerTimer as { unref: () => void }).unref();
  }

  return stopWebhookIpAllowlistScheduler;
}

export function stopWebhookIpAllowlistScheduler(): void {
  if (schedulerTimer) {
    clearInterval(schedulerTimer);
    schedulerTimer = null;
  }
}

export function isWebhookIpAllowlistSchedulerRunning(): boolean {
  return schedulerTimer !== null;
}

/**
 * Determine the webhook caller IP using `TRUSTED_PROXY_HOP_COUNT` / `TRUSTED_PROXY_IPS`,
 * falling back to `directIp` only when the app is explicitly configured as directly exposed.
 */
export function resolveWebhookClientIp(
  headers: Headers,
  options: Pick<WebhookIpAllowlistOptions, "trustedHopCount" | "trustedProxies" | "directIp"> = {},
): string {
  const fromHeaders = getClientIp(headers, {
    trustedHopCount: options.trustedHopCount,
    trustedProxies: options.trustedProxies,
  });

  if (fromHeaders !== UNKNOWN_CLIENT_IP) {
    return fromHeaders;
  }

  const hopCount = options.trustedHopCount ?? resolveHopCount(process.env.TRUSTED_PROXY_HOP_COUNT);
  const trustedProxies =
    options.trustedProxies ?? parseTrustedProxies(process.env.TRUSTED_PROXY_IPS);

  if (hopCount === 0 && trustedProxies.length === 0 && options.directIp) {
    const normalizedDirect = normalizeIp(options.directIp);
    if (normalizedDirect) return normalizedDirect;
  }

  return UNKNOWN_CLIENT_IP;
}

/**
 * Enforce GitHub webhook source IP allowlisting before body parsing when
 * `GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED=true`. Never blocks if the allowlist cannot
 * be fetched and no cached ranges exist.
 */
export async function verifyGithubWebhookSourceIp(
  req: Pick<Request, "headers"> & { ip?: string | null },
  options: WebhookIpAllowlistOptions = {},
): Promise<WebhookSourceIpCheckResult> {
  if (!isWebhookIpAllowlistEnabled()) {
    return {
      allowed: true,
      enabled: false,
      clientIp: null,
      source: "disabled",
      reason: "disabled",
    };
  }

  // In serverless environments (e.g. Vercel), getWebhookIpAllowlist refreshes on-demand
  // when stale; avoid spinning up a background setInterval timer per instance.
  if (!schedulerTimer && process.env.VERCEL !== "1") {
    startWebhookIpAllowlistScheduler({ ...options, eagerRefresh: false });
  }

  const clientIp = resolveWebhookClientIp(req.headers, {
    ...options,
    directIp: options.directIp ?? req.ip ?? null,
  });

  const allowlist = await getWebhookIpAllowlist(options);
  if (allowlist.parsed.length === 0) {
    logger.warn(
      "[WebhookIpAllowlist] Allowlist is unavailable and no cached ranges exist; failing open so valid webhooks are not blocked",
      { clientIp },
    );
    return {
      allowed: true,
      enabled: true,
      clientIp,
      source: "unavailable",
      reason: "fail_open_no_cache",
    };
  }

  if (clientIp === UNKNOWN_CLIENT_IP) {
    return {
      allowed: false,
      enabled: true,
      clientIp,
      source: allowlist.source,
      reason: "untrusted_or_unknown_client_ip",
    };
  }

  const audit = validateCidrAllowlistEntries(allowlist.cidrs);
  if (audit.overlyBroadEntries.length > 0) {
    logger.warn("[WebhookIpAllowlist] Broad /0 wildcard CIDR detected in webhook allowlist", {
      overlyBroadEntries: audit.overlyBroadEntries,
    });
  }

  const matched = matchIpAgainstCidrs(clientIp, allowlist.parsed);
  if (matched) {
    return {
      allowed: true,
      enabled: true,
      clientIp,
      matchedCidr: matched.raw,
      source: allowlist.source,
      reason: "matched",
    };
  }

  return {
    allowed: false,
    enabled: true,
    clientIp,
    source: allowlist.source,
    reason: "ip_not_in_allowlist",
  };
}

/**
 * Verifies a client IP against a static CIDR list while auditing malformed or
 * overly broad `/0` wildcard entries.
 */
export function verifyStaticWebhookSourceIp(
  clientIp: string,
  allowlistCidrs: readonly string[],
): {
  allowed: boolean;
  matchedCidr?: string;
  audit: CidrAllowlistAuditResult;
} {
  const audit = validateCidrAllowlistEntries(allowlistCidrs);
  const match = isWebhookSourceIpInCidrs(clientIp, audit.validCidrs);
  return {
    allowed: match.allowed,
    matchedCidr: match.matchedCidr,
    audit,
  };
}
