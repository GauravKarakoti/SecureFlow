export const DEFAULT_MAX_RETRY_AFTER_MS = 300_000;
export const DEFAULT_IN_REQUEST_WAIT_CAP_MS = 60_000;

export interface CidrAllowlistAuditResult {
  validCidrs: string[];
  invalidEntries: string[];
  overlyBroadEntries: string[];
  ipv4Count: number;
  ipv6Count: number;
  safe: boolean;
}

export interface SecondaryRateLimitGovernorInput {
  retryAfterHeader?: string | number | null;
  rateLimitResetHeader?: string | number | null;
  consecutiveSecondaryHits?: number;
  nowMs?: number;
  defaultDelayMs?: number;
  maxWaitMs?: number;
  maxInRequestWaitMs?: number;
}

export interface SecondaryRateLimitGovernorDecision {
  delayMs: number;
  delaySeconds: number;
  source: "retry-after-seconds" | "retry-after-date" | "x-ratelimit-reset" | "exponential-fallback";
  deferToQueue: boolean;
  clamped: boolean;
  reason: string;
}

function parseIpv4Int(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip.trim());
  if (!m) return null;
  let out = 0;
  for (let i = 1; i <= 4; i++) {
    const seg = m[i]!;
    if (seg.length > 1 && seg.startsWith("0")) return null;
    const n = Number(seg);
    if (n < 0 || n > 255) return null;
    out = (out << 8) + n;
  }
  return out >>> 0;
}

function parseIpv6BigInt(ip: string): bigint | null {
  let clean = ip.trim();
  if (!clean) return null;
  if (clean.startsWith("[") && clean.endsWith("]")) {
    clean = clean.slice(1, -1);
  }
  const zoneIdx = clean.indexOf("%");
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx);
  if (!clean.includes(":")) return null;

  const parts = clean.split("::");
  if (parts.length > 2) return null;

  const parseHalf = (side: string, allowV4Tail: boolean): number[] | null => {
    if (side === "") return [];
    const tokens = side.split(":");
    const hextets: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!;
      if (!tok) return null;
      if (tok.includes(".")) {
        if (!allowV4Tail || i !== tokens.length - 1) return null;
        const v4 = parseIpv4Int(tok);
        if (v4 === null) return null;
        hextets.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        hextets.push(parseInt(tok, 16));
      }
    }
    return hextets;
  };

  let groups: number[];
  if (parts.length === 2) {
    const left = parseHalf(parts[0]!, false);
    const right = parseHalf(parts[1]!, true);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array<number>(missing).fill(0), ...right];
  } else {
    const full = parseHalf(clean, true);
    if (!full || full.length !== 8) return null;
    groups = full;
  }

  let acc = BigInt(0);
  for (const h of groups) {
    acc = (acc << BigInt(16)) | BigInt(h);
  }
  return acc;
}

type GuardParsedCidr =
  | { family: 4; raw: string; network: number; mask: number; prefix: number }
  | { family: 6; raw: string; network: bigint; mask: bigint; prefix: number };

const IPV6_ALL_ONES = (BigInt(1) << BigInt(128)) - BigInt(1);
const IPV4_MAPPED_PREFIX = BigInt(0xffff) << BigInt(32);

function parseGuardCidr(raw: string): GuardParsedCidr | null {
  const token = raw.trim();
  if (!token) return null;
  const slash = token.indexOf("/");
  const addr = slash === -1 ? token : token.slice(0, slash);
  const prefixRaw = slash === -1 ? null : token.slice(slash + 1);
  if (!addr) return null;

  if (!addr.includes(":")) {
    const ipInt = parseIpv4Int(addr);
    if (ipInt === null) return null;
    const prefix = prefixRaw === null ? 32 : Number(prefixRaw);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return { family: 4, raw: `${addr}/${prefix}`, network: (ipInt & mask) >>> 0, mask, prefix };
  }

  const ipV6 = parseIpv6BigInt(addr);
  if (ipV6 === null) return null;
  const prefix = prefixRaw === null ? 128 : Number(prefixRaw);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null;
  const mask =
    prefix === 0 ? BigInt(0) : (IPV6_ALL_ONES << BigInt(128 - prefix)) & IPV6_ALL_ONES;
  return { family: 6, raw: `${addr}/${prefix}`, network: ipV6 & mask, mask, prefix };
}

/**
 * Validates CIDR allowlist entries, counting IPv4/IPv6 coverage and flagging
 * malformed or overly permissive wildcard ranges (`0.0.0.0/0`, `::/0`, `/0`).
 */
export function validateCidrAllowlistEntries(
  rawCidrs: readonly string[],
): CidrAllowlistAuditResult {
  const validCidrs: string[] = [];
  const invalidEntries: string[] = [];
  const overlyBroadEntries: string[] = [];
  const seen = new Set<string>();
  let ipv4Count = 0;
  let ipv6Count = 0;

  for (const raw of rawCidrs) {
    const parsed = parseGuardCidr(raw);
    if (!parsed) {
      invalidEntries.push(raw);
      continue;
    }
    if (parsed.prefix === 0) {
      overlyBroadEntries.push(parsed.raw);
    }
    if (!seen.has(parsed.raw)) {
      seen.add(parsed.raw);
      validCidrs.push(parsed.raw);
      if (parsed.family === 4) ipv4Count += 1;
      else ipv6Count += 1;
    }
  }

  return {
    validCidrs,
    invalidEntries,
    overlyBroadEntries,
    ipv4Count,
    ipv6Count,
    safe: invalidEntries.length === 0 && overlyBroadEntries.length === 0 && validCidrs.length > 0,
  };
}

/**
 * Checks whether a client IPv4, IPv6, or IPv4-mapped IPv6 address belongs to any
 * safe CIDR range in the supplied allowlist (ignoring overly broad `/0` wildcards
 * unless `allowWildcards: true`).
 */
export function isWebhookSourceIpInCidrs(
  clientIp: string,
  allowlistCidrs: readonly string[],
  options: { allowWildcards?: boolean } = {},
): { allowed: boolean; matchedCidr?: string } {
  const parsedCidrs = allowlistCidrs
    .map(parseGuardCidr)
    .filter((entry): entry is GuardParsedCidr => entry !== null)
    .filter((entry) => options.allowWildcards || entry.prefix > 0);

  const v4 = parseIpv4Int(clientIp);
  const v6 = v4 === null ? parseIpv6BigInt(clientIp) : null;
  if (v4 === null && v6 === null) {
    return { allowed: false };
  }

  const effectiveV4 =
    v4 !== null
      ? v4
      : v6 !== null && (v6 >> BigInt(32)) === BigInt(0xffff)
        ? Number(v6 & BigInt(0xffffffff)) >>> 0
        : null;

  const effectiveV6 =
    v6 !== null
      ? v6
      : v4 !== null
        ? IPV4_MAPPED_PREFIX | BigInt(v4)
        : null;

  for (const cidr of parsedCidrs) {
    if (cidr.family === 4 && effectiveV4 !== null) {
      if (((effectiveV4 & cidr.mask) >>> 0) === cidr.network) {
        return { allowed: true, matchedCidr: cidr.raw };
      }
    } else if (cidr.family === 6 && effectiveV6 !== null) {
      if ((effectiveV6 & cidr.mask) === cidr.network) {
        return { allowed: true, matchedCidr: cidr.raw };
      }
    }
  }

  return { allowed: false };
}

/**
 * Governs GitHub primary/secondary rate-limit retry delays from `Retry-After`
 * (integer seconds or HTTP-date), `x-ratelimit-reset`, and surge escalation,
 * bounding delays and indicating whether callers should defer to a queue.
 */
export function evaluateSecondaryRateLimitGovernor(
  input: SecondaryRateLimitGovernorInput,
): SecondaryRateLimitGovernorDecision {
  const nowMs = input.nowMs ?? Date.now();
  const maxWaitMs = Math.max(1_000, input.maxWaitMs ?? DEFAULT_MAX_RETRY_AFTER_MS);
  const maxInRequestWaitMs = Math.max(1_000, input.maxInRequestWaitMs ?? DEFAULT_IN_REQUEST_WAIT_CAP_MS);
  const defaultDelayMs = Math.max(1_000, input.defaultDelayMs ?? 60_000);

  let rawDelayMs: number | null = null;
  let source: SecondaryRateLimitGovernorDecision["source"] = "exponential-fallback";

  if (input.retryAfterHeader !== undefined && input.retryAfterHeader !== null) {
    const rawStr = String(input.retryAfterHeader).trim();
    const numericSec = Number(rawStr);
    if (rawStr !== "" && Number.isFinite(numericSec) && numericSec > 0) {
      rawDelayMs = Math.round(numericSec * 1000);
      source = "retry-after-seconds";
    } else if (rawStr !== "") {
      const parsedDateMs = Date.parse(rawStr);
      if (Number.isFinite(parsedDateMs) && parsedDateMs > nowMs) {
        rawDelayMs = Math.round(parsedDateMs - nowMs);
        source = "retry-after-date";
      }
    }
  }

  if (rawDelayMs === null && input.rateLimitResetHeader !== undefined && input.rateLimitResetHeader !== null) {
    const resetSec = Number(String(input.rateLimitResetHeader).trim());
    if (Number.isFinite(resetSec) && resetSec > 0) {
      const deltaMs = resetSec * 1000 - nowMs;
      if (deltaMs > 0) {
        rawDelayMs = Math.round(deltaMs + 1_000);
        source = "x-ratelimit-reset";
      }
    }
  }

  if (rawDelayMs === null) {
    const surgeFactor = Math.pow(2, Math.max(0, Math.min(4, input.consecutiveSecondaryHits ?? 0)));
    rawDelayMs = Math.round(defaultDelayMs * surgeFactor);
    source = "exponential-fallback";
  }

  const clamped = rawDelayMs > maxWaitMs;
  const delayMs = Math.max(1_000, Math.min(maxWaitMs, rawDelayMs));
  const delaySeconds = Math.ceil(delayMs / 1000);
  const deferToQueue = delayMs > maxInRequestWaitMs;

  return {
    delayMs,
    delaySeconds,
    source,
    deferToQueue,
    clamped,
    reason: deferToQueue
      ? `Rate-limit cooldown (${delaySeconds}s via ${source}) exceeds in-request cap (${Math.ceil(maxInRequestWaitMs / 1000)}s); deferring to queue.`
      : `Rate-limit cooldown (${delaySeconds}s via ${source}) within in-request retry budget.`,
  };
}
