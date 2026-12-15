/**
 * Deterministic inline-suppression expiry, reason-code, and wildcard-abuse
 * guard (#2762).
 */

export type SuppressionRejectionCode =
  | "EXPIRED"
  | "WILDCARD_ABUSE"
  | "MISSING_JUSTIFICATION";

export interface SuppressionValidationInput {
  filePattern?: string | null;
  ruleId?: string | null;
  severity?: string | null;
  reason?: string | null;
  ticketId?: string | null;
  expiresAt?: Date | string | number | null;
  nowMs?: number;
}

export interface SuppressionValidationResult {
  valid: boolean;
  reasons: SuppressionRejectionCode[];
  messages: string[];
}

const BROAD_WILDCARD_RE = /^(?:\*|\*\*|\*\*\/\*|\*\/\*|\*\.[a-z0-9]+)$/i;

export function validateSuppressionRule(
  input: SuppressionValidationInput,
): SuppressionValidationResult {
  const reasons: SuppressionRejectionCode[] = [];
  const messages: string[] = [];
  const nowMs = input.nowMs ?? Date.now();

  if (input.expiresAt !== undefined && input.expiresAt !== null && input.expiresAt !== "") {
    const expMs =
      typeof input.expiresAt === "number"
        ? input.expiresAt
        : new Date(input.expiresAt).getTime();
    if (!Number.isFinite(expMs) || expMs <= nowMs) {
      reasons.push("EXPIRED");
      messages.push("Suppression rule has expired or has an invalid expiration timestamp.");
    }
  }

  const filePat = input.filePattern?.trim() ?? "";
  const rulePat = input.ruleId?.trim() ?? "";
  if (
    (filePat && BROAD_WILDCARD_RE.test(filePat)) ||
    rulePat === "*" ||
    rulePat === "**" ||
    (!filePat && !rulePat)
  ) {
    reasons.push("WILDCARD_ABUSE");
    messages.push(
      "Suppression scope is overly broad (global wildcard filePattern or ruleId).",
    );
  }

  const sev = (input.severity ?? "").trim().toUpperCase();
  const requiresJustification = sev === "CRITICAL" || sev === "HIGH";
  const hasReason = Boolean(input.reason && input.reason.trim().length >= 8);
  const hasTicket = Boolean(input.ticketId && input.ticketId.trim().length >= 2);

  if (requiresJustification && !hasReason && !hasTicket) {
    reasons.push("MISSING_JUSTIFICATION");
    messages.push(
      `${sev} suppression requires a justification reason (>= 8 chars) or ticketId.`,
    );
  }

  return {
    valid: reasons.length === 0,
    reasons,
    messages,
  };
}
