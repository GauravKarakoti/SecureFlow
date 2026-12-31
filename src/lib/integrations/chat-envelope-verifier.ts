import crypto from "node:crypto";

export type WebhookSignatureProvider = "slack" | "teams" | "generic";

export interface ProviderSignatureVerifyInput {
  provider: WebhookSignatureProvider;
  rawBody: string;
  headers: Readonly<Record<string, string | undefined>> | Headers;
  secret: string;
  nowSeconds?: number;
  maxTimestampSkewSeconds?: number;
}

export interface ProviderSignatureVerifyResult {
  valid: boolean;
  provider: WebhookSignatureProvider;
  reason?:
    | "MISSING_SECRET"
    | "MISSING_SIGNATURE"
    | "MISSING_TIMESTAMP"
    | "TIMESTAMP_EXPIRED"
    | "TIMESTAMP_FUTURE"
    | "SIGNATURE_MISMATCH";
}

export interface ScrubbedChatDeadLetterEnvelope {
  provider: string;
  maskedDestination: string;
  errorSummary: string;
  attemptCount: number;
  recordedAtIso: string;
  payloadSummary: string;
}

function readHeaderCaseInsensitive(
  headers: Readonly<Record<string, string | undefined>> | Headers,
  name: string,
): string | null {
  if (headers instanceof Headers) {
    return headers.get(name);
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower && typeof v === "string") {
      return v;
    }
  }
  return null;
}

/**
 * Scrubs incoming webhook secrets, Telegram bot tokens, Discord webhook tokens,
 * Teams URL query secrets, and Bearer tokens from error messages and diagnostics.
 */
export function scrubChatWebhookSecrets(input: string): string {
  if (!input || typeof input !== "string") return "";

  return input
    .replace(
      /(https:\/\/hooks\.slack\.com\/services\/)[A-Za-z0-9/_-]+/gi,
      "$1[REDACTED]",
    )
    .replace(
      /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/)[A-Za-z0-9._-]+/gi,
      "$1[REDACTED]",
    )
    .replace(/(\/bot)\d+:[A-Za-z0-9_-]+/gi, "$1[REDACTED]")
    .replace(/([?&](?:sig|token|access_token|secret|key)=)[^&\s]+/gi, "$1[REDACTED]")
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[REDACTED]");
}

function timingSafeCompareStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Verifies inbound webhook / interactive callback signatures across Slack (`v0=`),
 * Microsoft Teams (`HMAC ...`), and generic HMAC-SHA256 webhooks with replay protection.
 */
export function verifyProviderWebhookSignature(
  input: ProviderSignatureVerifyInput,
): ProviderSignatureVerifyResult {
  if (!input.secret || !input.secret.trim()) {
    return { valid: false, provider: input.provider, reason: "MISSING_SECRET" };
  }

  const nowSec = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const maxSkew = Math.max(1, Math.floor(input.maxTimestampSkewSeconds ?? 300));

  if (input.provider === "slack") {
    const tsHeader = readHeaderCaseInsensitive(input.headers, "x-slack-request-timestamp");
    const sigHeader = readHeaderCaseInsensitive(input.headers, "x-slack-signature");
    if (!tsHeader || !tsHeader.trim()) {
      return { valid: false, provider: "slack", reason: "MISSING_TIMESTAMP" };
    }
    const tsNum = Number(tsHeader.trim());
    if (!Number.isFinite(tsNum)) {
      return { valid: false, provider: "slack", reason: "MISSING_TIMESTAMP" };
    }
    if (nowSec - tsNum > maxSkew) {
      return { valid: false, provider: "slack", reason: "TIMESTAMP_EXPIRED" };
    }
    if (tsNum - nowSec > maxSkew) {
      return { valid: false, provider: "slack", reason: "TIMESTAMP_FUTURE" };
    }
    if (!sigHeader || !sigHeader.trim()) {
      return { valid: false, provider: "slack", reason: "MISSING_SIGNATURE" };
    }

    const baseString = `v0:${Math.floor(tsNum)}:${input.rawBody}`;
    const expected = `v0=${crypto
      .createHmac("sha256", input.secret)
      .update(baseString, "utf8")
      .digest("hex")}`;

    if (!timingSafeCompareStrings(sigHeader.trim().toLowerCase(), expected)) {
      return { valid: false, provider: "slack", reason: "SIGNATURE_MISMATCH" };
    }
    return { valid: true, provider: "slack" };
  }

  if (input.provider === "teams") {
    const authHeader =
      readHeaderCaseInsensitive(input.headers, "authorization") ??
      readHeaderCaseInsensitive(input.headers, "x-teams-signature");
    if (!authHeader || !authHeader.trim()) {
      return { valid: false, provider: "teams", reason: "MISSING_SIGNATURE" };
    }

    const received = authHeader.trim().replace(/^HMAC\s+/i, "");
    const secretBuf = Buffer.from(input.secret, "base64");
    const key = secretBuf.length > 0 ? secretBuf : Buffer.from(input.secret, "utf8");
    const expectedB64 = crypto
      .createHmac("sha256", key)
      .update(input.rawBody, "utf8")
      .digest("base64");

    if (!timingSafeCompareStrings(received, expectedB64)) {
      return { valid: false, provider: "teams", reason: "SIGNATURE_MISMATCH" };
    }
    return { valid: true, provider: "teams" };
  }

  // Generic SHA-256 HMAC webhook
  const sigHeader =
    readHeaderCaseInsensitive(input.headers, "x-webhook-signature") ??
    readHeaderCaseInsensitive(input.headers, "x-hub-signature-256");
  if (!sigHeader || !sigHeader.trim()) {
    return { valid: false, provider: "generic", reason: "MISSING_SIGNATURE" };
  }

  const normalized = sigHeader.trim().toLowerCase().replace(/^sha256=/, "");
  const expectedHex = crypto
    .createHmac("sha256", input.secret)
    .update(input.rawBody, "utf8")
    .digest("hex");

  if (!timingSafeCompareStrings(normalized, expectedHex)) {
    return { valid: false, provider: "generic", reason: "SIGNATURE_MISMATCH" };
  }

  return { valid: true, provider: "generic" };
}

/**
 * Constructs a secret-scrubbed dead-letter envelope for failed chat alerts
 * without preserving webhook URLs, bot tokens, or source code snippets.
 */
export function buildScrubbedChatDeadLetterEnvelope(input: {
  provider: string;
  webhookUrl: string;
  payloadSummary: string;
  errorMessage: string;
  attemptCount: number;
  timestampMs?: number;
}): ScrubbedChatDeadLetterEnvelope {
  let maskedDestination = "[INVALID_DESTINATION]";
  try {
    const parsed = new URL(input.webhookUrl);
    maskedDestination = `${parsed.protocol}//${parsed.host}/[REDACTED]`;
  } catch {
    maskedDestination = scrubChatWebhookSecrets(input.webhookUrl).slice(0, 120);
  }

  return {
    provider: input.provider.trim().toLowerCase(),
    maskedDestination,
    errorSummary: scrubChatWebhookSecrets(input.errorMessage).slice(0, 300),
    attemptCount: Math.max(1, Math.floor(input.attemptCount)),
    recordedAtIso: new Date(input.timestampMs ?? Date.now()).toISOString(),
    payloadSummary: scrubChatWebhookSecrets(input.payloadSummary).slice(0, 240),
  };
}
