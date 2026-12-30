import type { LifeSavingAction } from "./schemas";

export type MediaKind = "image" | "audio";

export interface MediaBufferVerificationResult {
  valid: boolean;
  kind: MediaKind;
  detectedSignature: "png" | "jpeg" | "webp" | "wav" | "mp3" | "ogg" | "unknown";
  safeBase64: string;
  truncated: boolean;
  reason?: string;
}

export interface DegradedAdvisoryImpactLike {
  repositoryName: string;
  matchedVersions: readonly string[];
  exposureScore: number;
}

export interface DegradedFallbackInput {
  rawText: string;
  advisoryId?: string | null;
  advisorySeverity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  impacts?: readonly DegradedAdvisoryImpactLike[];
  failureReason?: string;
}

const DISGUISED_TEXT_PREFIXES = ["<!doctype", "<html", "<svg", "<?xml", "<script"];

function detectMediaMagic(bytes: Buffer): MediaBufferVerificationResult["detectedSignature"] {
  if (bytes.length >= 4 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    return "png";
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "jpeg";
  }
  if (
    bytes.length >= 12 &&
    bytes.subarray(0, 4).toString("ascii") === "RIFF" &&
    bytes.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "webp";
  }
  if (
    bytes.length >= 12 &&
    bytes.subarray(0, 4).toString("ascii") === "RIFF" &&
    bytes.subarray(8, 12).toString("ascii") === "WAVE"
  ) {
    return "wav";
  }
  if (
    (bytes.length >= 3 && bytes.subarray(0, 3).toString("ascii") === "ID3") ||
    (bytes.length >= 2 && bytes[0] === 0xff && (bytes[1]! & 0xe0) === 0xe0)
  ) {
    return "mp3";
  }
  if (bytes.length >= 4 && bytes.subarray(0, 4).toString("ascii") === "OggS") {
    return "ogg";
  }
  return "unknown";
}

function isSignatureCompatible(
  sig: MediaBufferVerificationResult["detectedSignature"],
  kind: MediaKind,
): boolean {
  if (kind === "image") return sig === "png" || sig === "jpeg" || sig === "webp";
  return sig === "wav" || sig === "mp3" || sig === "ogg";
}

/**
 * Verifies attachment bytes against disguised script/HTML/executable headers
 * and encodes within a 3-byte-aligned raw limit so base64 never corrupts mid-quartet.
 */
export function verifyMediaBufferIntegrity(
  buffer: Buffer,
  declaredMimeType: string | undefined,
  kind: MediaKind,
  options: { maxBase64Chars?: number; requireKnownMagic?: boolean } = {},
): MediaBufferVerificationResult {
  if (!Buffer.isBuffer(buffer) || buffer.byteLength === 0) {
    return {
      valid: false,
      kind,
      detectedSignature: "unknown",
      safeBase64: "",
      truncated: false,
      reason: "Attachment buffer is empty.",
    };
  }

  // Reject executable PE ('MZ'), ELF binaries, shebangs, and HTML/SVG polyglots unconditionally
  if (
    (buffer[0] === 0x4d && buffer[1] === 0x5a) ||
    (buffer[0] === 0x7f && buffer.subarray(1, 4).toString("ascii") === "ELF") ||
    buffer.subarray(0, 2).toString("ascii") === "#!"
  ) {
    return {
      valid: false,
      kind,
      detectedSignature: "unknown",
      safeBase64: "",
      truncated: false,
      reason: `Executable binary header rejected for ${kind} attachment.`,
    };
  }

  const headText = buffer
    .subarray(0, Math.min(64, buffer.byteLength))
    .toString("utf8")
    .trimStart()
    .toLowerCase();

  if (DISGUISED_TEXT_PREFIXES.some((prefix) => headText.startsWith(prefix))) {
    return {
      valid: false,
      kind,
      detectedSignature: "unknown",
      safeBase64: "",
      truncated: false,
      reason: `Disguised HTML/SVG/XML payload rejected for ${kind} attachment (${declaredMimeType ?? "unknown mime"}).`,
    };
  }

  const detectedSignature = detectMediaMagic(buffer);
  if (options.requireKnownMagic && !isSignatureCompatible(detectedSignature, kind)) {
    return {
      valid: false,
      kind,
      detectedSignature,
      safeBase64: "",
      truncated: false,
      reason: `Magic bytes (${detectedSignature}) do not match expected ${kind} format.`,
    };
  }

  const maxChars = Math.max(4, Math.floor(options.maxBase64Chars ?? 4000));
  // Each 3 raw bytes produce 4 base64 chars; align slice cleanly to whole 3-byte multiples
  const maxRawBytes = Math.max(3, Math.floor((maxChars * 3) / 4) - (Math.floor((maxChars * 3) / 4) % 3));
  const truncated = buffer.byteLength > maxRawBytes;
  const boundedSlice = truncated ? buffer.subarray(0, maxRawBytes) : buffer;

  return {
    valid: true,
    kind,
    detectedSignature,
    safeBase64: boundedSlice.toString("base64"),
    truncated,
  };
}

/**
 * Produces a deterministic, schema-compliant conservative containment action when
 * live MCP Threat Intel or LLM calls fail during an active emergency intake.
 */
export function buildDegradedEmergencyFallbackPlan(
  input: DegradedFallbackInput,
): LifeSavingAction {
  const impacts = [...(input.impacts ?? [])].sort(
    (a, b) => b.exposureScore - a.exposureScore || a.repositoryName.localeCompare(b.repositoryName),
  );
  const topImpact = impacts[0];
  const rawTarget = topImpact
    ? topImpact.repositoryName.replace(/[^A-Za-z0-9._:-]/g, "_")
    : "Production_Perimeter";
  const target = rawTarget.slice(0, 120) || "Production_Perimeter";

  const hasCredentialSignal = /\b(?:secret|token|key|leaked|compromis|exfiltrat|credential)\b/i.test(
    input.rawText,
  );
  const hasCriticalBlast =
    impacts.length > 0 &&
    (input.advisorySeverity === "CRITICAL" || (topImpact?.exposureScore ?? 0) >= 80);

  const action: LifeSavingAction["action"] = hasCredentialSignal
    ? "CREDENTIAL_REVOCATION"
    : hasCriticalBlast
      ? "ISOLATE"
      : "MONITOR";

  const confidence = hasCriticalBlast ? 0.85 : hasCredentialSignal ? 0.78 : 0.65;
  const rationaleParts = [
    `Circuit-degraded deterministic fallback triggered (${input.failureReason ?? "upstream unavailable"}).`,
  ];
  if (input.advisoryId) {
    rationaleParts.push(`Matched P0 advisory ${input.advisoryId} across ${impacts.length} repo(s).`);
  }

  return {
    action,
    target,
    confidence,
    rationale: rationaleParts.join(" ").slice(0, 950),
    sourceInputs: ["text"],
    metadata: {
      degradedMode: true,
      impactedRepoCount: impacts.length,
      advisoryId: input.advisoryId ?? null,
    },
  };
}
