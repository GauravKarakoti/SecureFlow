import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

export type CanaryMatchType = "exact" | "normalized" | "encoded";

export interface CanaryInspectionResult {
  leaked: boolean;
  matchType?: CanaryMatchType;
  sanitizedText: string;
  redactedCount: number;
}

const ZERO_WIDTH_REGEX = /[\u200B-\u200D\uFEFF\u2060]/g;
const BASE64_CHUNK_REGEX = /[A-Za-z0-9+/]{16,}={0,2}/g;
const HEX_CHUNK_REGEX = /\b(?:[0-9a-fA-F]{2}){12,}\b/g;

export function generateScanCanary(scanId: string, secret: string): string {
  if (!secret || secret.length < 8) {
    throw new Error("Canary secret must be at least 8 characters.");
  }
  const mac = hmac(sha256, utf8ToBytes(secret), utf8ToBytes(`canary:${scanId}`));
  const digest = bytesToHex(mac).slice(0, 16);
  return `SF_CANARY_${digest}`;
}

export function normalizeObfuscatedOutput(text: string): string {
  if (!text) return "";
  return text.normalize("NFKC").replace(ZERO_WIDTH_REGEX, "");
}

function containsEncodedCanary(text: string, canary: string): boolean {
  const b64Matches = text.match(BASE64_CHUNK_REGEX) ?? [];
  for (const chunk of b64Matches) {
    try {
      const decoded = Buffer.from(chunk, "base64").toString("utf8");
      if (decoded.includes(canary) || normalizeObfuscatedOutput(decoded).includes(canary)) {
        return true;
      }
    } catch {
      // ignore invalid base64
    }
  }

  const hexMatches = text.match(HEX_CHUNK_REGEX) ?? [];
  for (const chunk of hexMatches) {
    try {
      const decoded = Buffer.from(chunk, "hex").toString("utf8");
      if (decoded.includes(canary) || normalizeObfuscatedOutput(decoded).includes(canary)) {
        return true;
      }
    } catch {
      // ignore invalid hex
    }
  }

  return false;
}

export function inspectOutputForCanaryLeak(
  output: string,
  canary: string,
  redactionMarker = "[REDACTED_CANARY]",
): CanaryInspectionResult {
  if (!output || !canary) {
    return { leaked: false, sanitizedText: output ?? "", redactedCount: 0 };
  }

  if (output.includes(canary)) {
    const parts = output.split(canary);
    return {
      leaked: true,
      matchType: "exact",
      sanitizedText: parts.join(redactionMarker),
      redactedCount: parts.length - 1,
    };
  }

  const normalized = normalizeObfuscatedOutput(output);
  if (normalized.includes(canary)) {
    const parts = normalized.split(canary);
    return {
      leaked: true,
      matchType: "normalized",
      sanitizedText: parts.join(redactionMarker),
      redactedCount: parts.length - 1,
    };
  }

  if (containsEncodedCanary(output, canary)) {
    let redactedCount = 0;
    let sanitizedText = output.replace(BASE64_CHUNK_REGEX, (chunk) => {
      try {
        const decoded = Buffer.from(chunk, "base64").toString("utf8");
        if (decoded.includes(canary) || normalizeObfuscatedOutput(decoded).includes(canary)) {
          redactedCount += 1;
          return redactionMarker;
        }
      } catch {
        // ignore
      }
      return chunk;
    });
    sanitizedText = sanitizedText.replace(HEX_CHUNK_REGEX, (chunk) => {
      try {
        const decoded = Buffer.from(chunk, "hex").toString("utf8");
        if (decoded.includes(canary) || normalizeObfuscatedOutput(decoded).includes(canary)) {
          redactedCount += 1;
          return redactionMarker;
        }
      } catch {
        // ignore
      }
      return chunk;
    });
    return {
      leaked: true,
      matchType: "encoded",
      sanitizedText,
      redactedCount: Math.max(1, redactedCount),
    };
  }

  return {
    leaked: false,
    sanitizedText: output,
    redactedCount: 0,
  };
}
