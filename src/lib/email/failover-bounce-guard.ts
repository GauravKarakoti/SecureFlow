import type { EmailPayload, MailTransport, SendMailResult } from "./mail-transport";

export type FailureClassification = "transient" | "permanent" | "unknown";

export interface SuppressedRecipientEntry {
  email: string;
  reason: string;
  suppressedAt: number;
  hardBounce: boolean;
}

export interface FailoverSendResult extends SendMailResult {
  usedTransport: "primary" | "secondary" | "none";
  failoverTriggered: boolean;
  suppressed: boolean;
  classification?: FailureClassification;
}

export interface FailoverRouterOptions {
  primary: MailTransport;
  secondary?: MailTransport;
  suppressionGuard?: BounceSuppressionGuard;
  autoSuppressHardBounces?: boolean;
}

const CRLF_PATTERN = /[\r\n]/;

function extractNormalizedEmail(raw: string): string {
  const match = raw.match(/<([^>]+)>/);
  const candidate = match?.[1] ?? raw;
  return candidate.trim().toLowerCase();
}

export function hasHeaderInjection(value: string | undefined): boolean {
  if (!value) return false;
  return CRLF_PATTERN.test(value);
}

export function validateEmailHeaders(payload: EmailPayload): {
  valid: boolean;
  error?: "HEADER_INJECTION_BLOCKED";
} {
  if (
    hasHeaderInjection(payload.to) ||
    hasHeaderInjection(payload.from) ||
    hasHeaderInjection(payload.subject)
  ) {
    return { valid: false, error: "HEADER_INJECTION_BLOCKED" };
  }
  return { valid: true };
}

export function classifyDeliveryError(errorMessage: string | undefined): FailureClassification {
  if (!errorMessage) return "unknown";
  const lower = errorMessage.toLowerCase();

  if (
    /\b55[0-4]\b/.test(lower) ||
    /\b5\.1\.[0-9]\b/.test(lower) ||
    lower.includes("user unknown") ||
    lower.includes("invalid recipient") ||
    lower.includes("mailbox unavailable") ||
    lower.includes("hard bounce") ||
    lower.includes("does not exist")
  ) {
    return "permanent";
  }

  if (
    /\b42[19]\b/.test(lower) ||
    /\b45[0-2]\b/.test(lower) ||
    /\b50[2-4]\b/.test(lower) ||
    lower.includes("timeout") ||
    lower.includes("timed out") ||
    lower.includes("econnreset") ||
    lower.includes("etimedout") ||
    lower.includes("econnrefused") ||
    lower.includes("rate limit") ||
    lower.includes("temporarily unavailable")
  ) {
    return "transient";
  }

  return "unknown";
}

export class BounceSuppressionGuard {
  private readonly entries = new Map<string, SuppressedRecipientEntry>();

  suppress(rawEmail: string, reason: string, hardBounce = true, now = Date.now()): void {
    const email = extractNormalizedEmail(rawEmail);
    if (!email) return;
    this.entries.set(email, {
      email,
      reason,
      suppressedAt: now,
      hardBounce,
    });
  }

  isSuppressed(rawEmail: string): boolean {
    const email = extractNormalizedEmail(rawEmail);
    return this.entries.has(email);
  }

  getEntry(rawEmail: string): SuppressedRecipientEntry | undefined {
    return this.entries.get(extractNormalizedEmail(rawEmail));
  }

  remove(rawEmail: string): boolean {
    return this.entries.delete(extractNormalizedEmail(rawEmail));
  }

  list(): SuppressedRecipientEntry[] {
    return Array.from(this.entries.values());
  }

  clear(): void {
    this.entries.clear();
  }
}

export const defaultBounceSuppressionGuard = new BounceSuppressionGuard();

export class FailoverMailRouter {
  private readonly primary: MailTransport;
  private readonly secondary?: MailTransport;
  private readonly suppressionGuard: BounceSuppressionGuard;
  private readonly autoSuppressHardBounces: boolean;

  constructor(options: FailoverRouterOptions) {
    this.primary = options.primary;
    this.secondary = options.secondary;
    this.suppressionGuard = options.suppressionGuard ?? defaultBounceSuppressionGuard;
    this.autoSuppressHardBounces = options.autoSuppressHardBounces ?? true;
  }

  async send(payload: EmailPayload): Promise<FailoverSendResult> {
    const headerCheck = validateEmailHeaders(payload);
    if (!headerCheck.valid) {
      return {
        success: false,
        error: "HEADER_INJECTION_BLOCKED",
        usedTransport: "none",
        failoverTriggered: false,
        suppressed: false,
      };
    }

    if (this.suppressionGuard.isSuppressed(payload.to)) {
      return {
        success: false,
        error: "SUPPRESSED_BOUNCE",
        usedTransport: "none",
        failoverTriggered: false,
        suppressed: true,
      };
    }

    let primaryResult: SendMailResult;
    try {
      primaryResult = await this.primary.sendMail(payload);
    } catch (err) {
      primaryResult = {
        success: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }

    if (primaryResult.success) {
      return {
        ...primaryResult,
        usedTransport: "primary",
        failoverTriggered: false,
        suppressed: false,
      };
    }

    const classification = classifyDeliveryError(primaryResult.error);
    if (classification === "permanent") {
      if (this.autoSuppressHardBounces) {
        this.suppressionGuard.suppress(
          payload.to,
          primaryResult.error ?? "Permanent 5xx bounce",
          true,
        );
      }
      return {
        ...primaryResult,
        usedTransport: "primary",
        failoverTriggered: false,
        suppressed: false,
        classification,
      };
    }

    if (!this.secondary) {
      return {
        ...primaryResult,
        usedTransport: "primary",
        failoverTriggered: false,
        suppressed: false,
        classification,
      };
    }

    try {
      const secondaryResult = await this.secondary.sendMail(payload);
      return {
        ...secondaryResult,
        usedTransport: "secondary",
        failoverTriggered: true,
        suppressed: false,
        classification,
      };
    } catch (err) {
      return {
        success: false,
        error: err instanceof Error ? err.message : String(err),
        usedTransport: "secondary",
        failoverTriggered: true,
        suppressed: false,
        classification,
      };
    }
  }
}
