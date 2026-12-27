import crypto from "node:crypto";

export interface ParsedTraceparent {
  version: string;
  traceId: string;
  parentId: string;
  traceFlags: string;
  sampled: boolean;
}

export interface SamplingDecision {
  sampled: boolean;
  reason: "WITHIN_BUDGET" | "ERROR_SPAN_FORCE_SAMPLED" | "BUDGET_EXHAUSTED";
  remainingBudget: number;
}

const TRACEPARENT_REGEX = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;
const ALL_ZERO_TRACE_ID = "0".repeat(32);
const ALL_ZERO_SPAN_ID = "0".repeat(16);

export function parseW3cTraceparent(header: string | null | undefined): ParsedTraceparent | null {
  if (!header || typeof header !== "string") return null;
  const trimmed = header.trim();
  const match = TRACEPARENT_REGEX.exec(trimmed);
  if (!match) return null;

  const [, version, traceId, parentId, traceFlags] = match;
  if (!version || !traceId || !parentId || !traceFlags) return null;
  if (version === "ff") return null;
  if (traceId === ALL_ZERO_TRACE_ID || parentId === ALL_ZERO_SPAN_ID) return null;

  const flagsByte = Number.parseInt(traceFlags, 16);
  return {
    version,
    traceId,
    parentId,
    traceFlags,
    sampled: (flagsByte & 0x01) === 0x01,
  };
}

export function createChildTraceContext(
  parentHeader: string | null | undefined,
  sampled = true,
): {
  traceparent: string;
  traceId: string;
  spanId: string;
  inheritedParent: boolean;
} {
  const parsed = parseW3cTraceparent(parentHeader);
  const traceId = parsed ? parsed.traceId : crypto.randomBytes(16).toString("hex");
  const spanId = crypto.randomBytes(8).toString("hex");
  const flags = sampled ? "01" : "00";
  return {
    traceparent: `00-${traceId}-${spanId}-${flags}`,
    traceId,
    spanId,
    inheritedParent: Boolean(parsed),
  };
}

export class SpanSamplingBudgetGuard {
  private readonly maxSpansPerWindow: number;
  private readonly windowMs: number;
  private windowStartMs = 0;
  private countInWindow = 0;

  constructor(options: { maxSpansPerWindow?: number; windowMs?: number } = {}) {
    this.maxSpansPerWindow = Math.max(1, Math.floor(options.maxSpansPerWindow ?? 500));
    this.windowMs = Math.max(1000, Math.floor(options.windowMs ?? 60_000));
  }

  shouldSampleSpan(isErrorSpan: boolean, nowMs = Date.now()): SamplingDecision {
    if (nowMs - this.windowStartMs >= this.windowMs) {
      this.windowStartMs = nowMs;
      this.countInWindow = 0;
    }

    if (isErrorSpan) {
      return {
        sampled: true,
        reason: "ERROR_SPAN_FORCE_SAMPLED",
        remainingBudget: Math.max(0, this.maxSpansPerWindow - this.countInWindow),
      };
    }

    if (this.countInWindow < this.maxSpansPerWindow) {
      this.countInWindow += 1;
      return {
        sampled: true,
        reason: "WITHIN_BUDGET",
        remainingBudget: this.maxSpansPerWindow - this.countInWindow,
      };
    }

    return {
      sampled: false,
      reason: "BUDGET_EXHAUSTED",
      remainingBudget: 0,
    };
  }
}
