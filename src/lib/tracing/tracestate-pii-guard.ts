export interface W3cTraceStateEntry {
  key: string;
  value: string;
}

export interface NormalizeW3cTraceStateResult {
  header: string;
  entries: W3cTraceStateEntry[];
  droppedMalformedCount: number;
  evictedForLimitCount: number;
  byteLength: number;
}

const MAX_TRACESTATE_ENTRIES = 32;
const SIMPLE_KEY_RE = /^[a-z][a-z0-9_\-*/]{0,255}$/;
const MULTI_TENANT_KEY_RE = /^[a-z0-9][a-z0-9_\-*/]{0,240}@[a-z][a-z0-9_\-*/]{0,13}$/;
const VALID_VALUE_RE =
  /^[\x21-\x2b\x2d-\x3c\x3e-\x7e][\x20-\x2b\x2d-\x3c\x3e-\x7e]{0,254}[\x21-\x2b\x2d-\x3c\x3e-\x7e]?$/;

function isValidTraceStateKey(key: string): boolean {
  return SIMPLE_KEY_RE.test(key) || MULTI_TENANT_KEY_RE.test(key);
}

function isValidTraceStateValue(value: string): boolean {
  if (!value || value.length > 256) return false;
  if (value.includes(",") || value.includes("=")) return false;
  return VALID_VALUE_RE.test(value);
}

/**
 * Parses, validates, deduplicates, prepends `secureflow=<entry>` when given,
 * and deterministically truncates right-most entries to comply with W3C Trace
 * Context bounds (<= 32 list members and <= `maxBytes`, default 512 bytes).
 */
export function normalizeW3cTraceState(
  rawHeader: string | null | undefined,
  secureflowVendorEntry?: string,
  maxBytes = 512,
): NormalizeW3cTraceStateResult {
  const byteCap = Math.max(32, Math.floor(maxBytes));
  const seenKeys = new Set<string>();
  const validEntries: W3cTraceStateEntry[] = [];
  let droppedMalformedCount = 0;

  if (typeof rawHeader === "string" && rawHeader.trim().length > 0) {
    for (const rawItem of rawHeader.split(",")) {
      const trimmed = rawItem.trim();
      if (!trimmed) continue;

      const eqIdx = trimmed.indexOf("=");
      if (eqIdx <= 0 || eqIdx !== trimmed.lastIndexOf("=")) {
        droppedMalformedCount += 1;
        continue;
      }

      const key = trimmed.slice(0, eqIdx).trim();
      const val = trimmed.slice(eqIdx + 1).trim();
      if (!isValidTraceStateKey(key) || !isValidTraceStateValue(val)) {
        droppedMalformedCount += 1;
        continue;
      }
      if (Buffer.byteLength(`${key}=${val}`, "utf8") > byteCap) {
        droppedMalformedCount += 1;
        continue;
      }
      if (seenKeys.has(key)) {
        continue;
      }
      seenKeys.add(key);
      validEntries.push({ key, value: val });
    }
  }

  let ordered = validEntries;
  if (typeof secureflowVendorEntry === "string" && secureflowVendorEntry.trim()) {
    const clean = secureflowVendorEntry.trim().replace(/^secureflow=/, "");
    if (
      isValidTraceStateValue(clean) &&
      Buffer.byteLength(`secureflow=${clean}`, "utf8") <= byteCap
    ) {
      ordered = [
        { key: "secureflow", value: clean },
        ...validEntries.filter((e) => e.key !== "secureflow"),
      ];
    } else {
      droppedMalformedCount += 1;
    }
  }

  let evictedForLimitCount = 0;
  while (ordered.length > MAX_TRACESTATE_ENTRIES) {
    ordered.pop();
    evictedForLimitCount += 1;
  }

  const render = (list: readonly W3cTraceStateEntry[]) =>
    list.map((e) => `${e.key}=${e.value}`).join(",");

  let header = render(ordered);
  while (ordered.length > 0 && Buffer.byteLength(header, "utf8") > byteCap) {
    ordered.pop();
    evictedForLimitCount += 1;
    header = render(ordered);
  }

  return {
    header,
    entries: ordered,
    droppedMalformedCount,
    evictedForLimitCount,
    byteLength: Buffer.byteLength(header, "utf8"),
  };
}

function scrubTelemetryString(raw: string): string {
  return raw
    .replace(
      /((?:https?|postgres(?:ql)?|redis|rediss|amqp):\/\/)([^\s/@:]+:[^\s/@]+@)/gi,
      "$1[REDACTED]@",
    )
    .replace(
      /([?&](?:access_token|token|code|secret|api_key|apikey|signature)=)[^&\s"'<>]+/gi,
      "$1[REDACTED]",
    )
    .replace(/\b(Bearer)\s+[A-Za-z0-9\-._~+/]+=*/gi, "$1 [REDACTED]")
    .replace(/\b(?:ghp|ghs|gho|ghu|ghr)_[A-Za-z0-9]{12,}\b/g, "[REDACTED_GH_TOKEN]")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{16,}\b/g, "[REDACTED_GH_PAT]")
    .replace(/\bsft_[A-Za-z0-9]{12,}\b/g, "[REDACTED_SF_TOKEN]")
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]");
}

function scrubTelemetryValue(value: unknown, seen: WeakSet<object>, depth: number): unknown {
  if (depth > 8) {
    return "[MAX_DEPTH_TRUNCATED]";
  }
  if (
    value === null ||
    value === undefined ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return value;
  }
  if (typeof value === "string") {
    return scrubTelemetryString(value);
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (value instanceof Error) {
    return {
      name: value.name,
      message: scrubTelemetryString(value.message),
    };
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) return "[Circular]";
    seen.add(value);
    return value.map((item) => scrubTelemetryValue(item, seen, depth + 1));
  }
  if (typeof value === "object") {
    if (seen.has(value)) return "[Circular]";
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (/^(password|secret|authorization|cookie|token|apiKey|privateKey)$/i.test(k)) {
        out[k] = "[REDACTED]";
        continue;
      }
      out[k] = scrubTelemetryValue(v, seen, depth + 1);
    }
    return out;
  }
  return scrubTelemetryString(String(value));
}

/**
 * Deeply redacts embedded credentials, query secrets, Bearer tokens, GitHub/SecureFlow
 * tokens, and email addresses from telemetry span attributes without mutating input objects.
 */
export function scrubTelemetrySpanAttributes<T extends Readonly<Record<string, unknown>>>(
  attributes: T,
): Record<string, unknown> {
  const seen = new WeakSet<object>();
  return scrubTelemetryValue(attributes, seen, 0) as Record<string, unknown>;
}
