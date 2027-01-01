/**
 * Deterministic Pre-Signed Cloud Storage URL & SAS Token Rules (#2995)
 *
 * Detects committed pre-signed URLs and Shared Access Signatures (SAS):
 *  1. AWS S3 / SigV4 & SigV2 pre-signed URLs (`SEC_AWS_PRESIGNED_URL`, CWE-798)
 *  2. Google Cloud Storage signed URLs (`SEC_GCP_SIGNED_URL`, CWE-798)
 *  3. Azure Storage SAS URLs and query/connection strings (`SEC_AZURE_SAS_TOKEN`, CWE-798)
 *
 * Security & Precision Controls:
 *  - Requires provider-specific companion query parameters (`X-Amz-*`, `X-Goog-*` /
 *    `GoogleAccessId`, Azure `sv=` / `se=` + `sp=` / `sr=` / `SharedAccessSignature=`)
 *    so ordinary URLs containing an unrelated `?sig=` parameter are never flagged.
 *  - Parses expiry parameters (`X-Amz-Date` + `X-Amz-Expires`, `X-Goog-Date` +
 *    `X-Goog-Expires`, `Expires`, Azure `se=` / `st=`) to classify links as:
 *      - Expired -> `LOW`
 *      - Active short-lived -> `HIGH`
 *      - Long-lived (>= 7 days) or non-expiring -> `CRITICAL`
 *  - Masks the cryptographic signature parameter (`X-Amz-Signature`, `X-Goog-Signature`,
 *    `Signature`, `sig`, `X-Amz-Security-Token`) in every output field.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const PRESIGNED_URL_RULE_IDS = {
  AWS_PRESIGNED_URL: "SEC_AWS_PRESIGNED_URL",
  GCP_SIGNED_URL: "SEC_GCP_SIGNED_URL",
  AZURE_SAS_TOKEN: "SEC_AZURE_SAS_TOKEN",
} as const;

export type PresignedUrlRuleId =
  (typeof PRESIGNED_URL_RULE_IDS)[keyof typeof PRESIGNED_URL_RULE_IDS];

export type PresignedProvider = "aws" | "gcp" | "azure";

export type ExpiryClassification = "expired" | "short-lived" | "long-lived" | "non-expiring";

export const DEFAULT_LONG_LIVED_SECONDS = 7 * 24 * 60 * 60; // 7 days

export interface PresignedUrlRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
  /** Reference clock used for expiry checks (defaults to `new Date()`). */
  now?: Date;
  /** Lifetime threshold (seconds) above which a link is considered long-lived. Default 7 days. */
  longLivedThresholdSeconds?: number;
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

interface ParsedCandidateMatch {
  ruleId: PresignedUrlRuleId;
  provider: PresignedProvider;
  providerLabel: string;
  rawToken: string;
  maskedToken: string;
  rawSignatures: string[];
  expiryState: ExpiryClassification;
  severity: Severity;
  expiryDetail: string;
}

const URL_EXTRACT_RE = /https?:\/\/[^\s"'`<>()\\]+/gi;
const BARE_SAS_CONN_RE = /SharedAccessSignature=[^\s"'`<>()]+/gi;
const SAS_PARAM_KV_RE = /^[a-z]{2,3}=.+$/i;
const SAS_SIG_KV_RE = /^sig=.+$/i;

function extractBareQuerySasTokens(line: string): string[] {
  const results: string[] = [];
  BARE_SAS_CONN_RE.lastIndex = 0;
  let sasMatch: RegExpExecArray | null;
  while ((sasMatch = BARE_SAS_CONN_RE.exec(line)) !== null) {
    results.push(sasMatch[0]!);
  }

  if (!/&sig=/i.test(line)) {
    return results;
  }

  for (const rawPiece of line.split(/[\s"'`<>()]+/)) {
    if (!rawPiece || !rawPiece.toLowerCase().includes("&sig=")) continue;
    const qIdx = rawPiece.indexOf("?");
    const hadQ = qIdx >= 0;
    const queryBody = hadQ ? rawPiece.slice(qIdx + 1) : rawPiece;
    const parts = queryBody.split("&");

    for (let sigIdx = 2; sigIdx < parts.length; sigIdx++) {
      if (!SAS_SIG_KV_RE.test(parts[sigIdx]!)) continue;
      let startIdx = sigIdx;
      while (startIdx > 0 && SAS_PARAM_KV_RE.test(parts[startIdx - 1]!)) {
        startIdx--;
      }
      if (sigIdx - startIdx >= 2) {
        const prefix = startIdx === 0 && hadQ ? "?" : "";
        results.push(`${prefix}${parts.slice(startIdx, sigIdx + 1).join("&")}`);
      }
    }
  }

  return results;
}

const PLACEHOLDER_SIG_RE =
  /^(?:your[_-].*|placeholder.*|dummy.*|example.*|sample.*|redacted|masked|0{6,}|x{6,}|[.\-*]+|\$\{[^}]+\}|<[^>]+>)$/i;

function extractLines(file: FileChange): AnalyzedLine[] {
  if (typeof file.content === "string" && file.content.trim()) {
    return file.content
      .replace(/\r\n/g, "\n")
      .split("\n")
      .map((content, idx) => ({ number: idx + 1, content, kind: "added" as const }));
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) return [];
  const isDiff = patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"));
  if (isDiff) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines.map((l) => ({
          number: l.number,
          content: l.content,
          kind: l.kind,
        }));
      }
    } catch {
      // Fall through
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((content, idx) => ({ number: idx + 1, content, kind: "added" as const }));
}

function parseQueryParamsCasePreserving(
  rawInput: string,
): Map<string, { rawKey: string; value: string }> {
  const map = new Map<string, { rawKey: string; value: string }>();
  let queryStr = rawInput;

  const qIdx = rawInput.indexOf("?");
  if (qIdx >= 0) {
    queryStr = rawInput.slice(qIdx + 1);
  } else if (/^SharedAccessSignature=/i.test(rawInput)) {
    queryStr = rawInput.replace(/^SharedAccessSignature=/i, "");
  }

  // Strip fragment if present
  const hashIdx = queryStr.indexOf("#");
  if (hashIdx >= 0) {
    queryStr = queryStr.slice(0, hashIdx);
  }

  for (const part of queryStr.split("&")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) continue;
    const rawKey = part.slice(0, eqIdx).trim();
    const rawVal = part.slice(eqIdx + 1).trim();
    let decodedVal = rawVal;
    try {
      decodedVal = decodeURIComponent(rawVal);
    } catch {
      // Keep raw value when percent encoding is incomplete
    }
    map.set(rawKey.toLowerCase(), { rawKey, value: decodedVal });
  }

  return map;
}

/**
 * Parses compact ISO-8601 (`YYYYMMDDTHHMMSSZ`), standard ISO-8601 (`2026-01-01T00:00:00Z`),
 * or Unix epoch seconds strings into epoch milliseconds.
 */
export function parseExpiryTimestampMs(raw?: string | null): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  // Unix epoch seconds (10+ digits)
  if (/^\d{9,12}$/.test(trimmed)) {
    const sec = Number(trimmed);
    return Number.isFinite(sec) ? sec * 1000 : null;
  }

  // AWS / GCP basic ISO-8601: 20251220T120000Z
  const basicIso = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/i.exec(trimmed);
  if (basicIso) {
    const [, y, mo, d, h, mi, s] = basicIso;
    const ms = Date.UTC(Number(y), Number(mo) - 1, Number(d), Number(h), Number(mi), Number(s));
    return Number.isFinite(ms) ? ms : null;
  }

  // Standard ISO date / datetime
  const parsed = Date.parse(trimmed);
  return Number.isFinite(parsed) ? parsed : null;
}

function classifyByWindow(params: {
  startMs?: number | null;
  expiresAtMs?: number | null;
  durationSeconds?: number | null;
  nowMs: number;
  longLivedThresholdSeconds: number;
}): { state: ExpiryClassification; severity: Severity; detail: string } {
  const { startMs, expiresAtMs, durationSeconds, nowMs, longLivedThresholdSeconds } = params;

  if (expiresAtMs !== null && expiresAtMs !== undefined) {
    const iso = new Date(expiresAtMs).toISOString();
    if (expiresAtMs <= nowMs) {
      return {
        state: "expired",
        severity: "LOW",
        detail: `expired at ${iso}`,
      };
    }

    const spanSeconds =
      startMs !== null && startMs !== undefined
        ? (expiresAtMs - startMs) / 1000
        : (expiresAtMs - nowMs) / 1000;

    if (spanSeconds >= longLivedThresholdSeconds) {
      const days = Math.round(spanSeconds / 86400);
      return {
        state: "long-lived",
        severity: "CRITICAL",
        detail: `long-lived (~${days}d lifetime, expires ${iso})`,
      };
    }

    return {
      state: "short-lived",
      severity: "HIGH",
      detail: `active short-lived link (expires ${iso})`,
    };
  }

  if (durationSeconds !== null && durationSeconds !== undefined) {
    if (durationSeconds <= 0) {
      return { state: "expired", severity: "LOW", detail: "non-positive expiry duration (0s)" };
    }
    if (durationSeconds >= longLivedThresholdSeconds) {
      const days = Math.round(durationSeconds / 86400);
      return {
        state: "long-lived",
        severity: "CRITICAL",
        detail: `long-lived (${durationSeconds}s / ~${days}d expiry window)`,
      };
    }
    return {
      state: "short-lived",
      severity: "HIGH",
      detail: `short-lived (${durationSeconds}s expiry window)`,
    };
  }

  return {
    state: "non-expiring",
    severity: "CRITICAL",
    detail: "missing expiration parameter (non-expiring or unbounded)",
  };
}

function isSkippableSignature(sig: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = sig.trim();
  if (!trimmed || trimmed.length < 6) return true;
  if (PLACEHOLDER_SIG_RE.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

function maskUrlSignatureParams(
  rawToken: string,
  paramNames: readonly string[],
): {
  maskedUrl: string;
  rawSignatures: string[];
} {
  let maskedUrl = rawToken;
  const rawSignatures: string[] = [];

  for (const name of paramNames) {
    const paramRe = new RegExp(`([?&;]${name}=)([^&#\\s"'<>]+)`, "gi");
    maskedUrl = maskedUrl.replace(paramRe, (_full, prefix: string, rawVal: string) => {
      rawSignatures.push(rawVal);
      return `${prefix}${maskSecretValue(rawVal)}`;
    });

    // Also cover bare `sig=...` at string start without leading `?`/`&`
    const startParamRe = new RegExp(`(^${name}=)([^&#\\s"'<>]+)`, "gi");
    maskedUrl = maskedUrl.replace(startParamRe, (_full, prefix: string, rawVal: string) => {
      if (!rawSignatures.includes(rawVal)) rawSignatures.push(rawVal);
      return `${prefix}${maskSecretValue(rawVal)}`;
    });
  }

  return { maskedUrl, rawSignatures };
}

function analyzeTokenCandidate(
  rawToken: string,
  nowMs: number,
  longLivedThresholdSeconds: number,
  customPlaceholders: readonly string[],
): ParsedCandidateMatch | null {
  const params = parseQueryParamsCasePreserving(rawToken);
  if (params.size === 0) return null;

  // 1. AWS Pre-Signed URL (SigV4 X-Amz-Signature or SigV2 AWSAccessKeyId + Signature)
  const amzSig = params.get("x-amz-signature")?.value;
  const hasAmzCompanion =
    params.has("x-amz-algorithm") ||
    params.has("x-amz-credential") ||
    params.has("x-amz-date") ||
    params.has("x-amz-expires") ||
    params.has("x-amz-signedheaders");
  const awsAccessId = params.get("awsaccesskeyid")?.value;
  const sigParam = params.get("signature")?.value;

  if (amzSig && hasAmzCompanion && !isSkippableSignature(amzSig, customPlaceholders)) {
    const signedAtMs = parseExpiryTimestampMs(params.get("x-amz-date")?.value);
    const expiresRaw = params.get("x-amz-expires")?.value;
    const expiresSec = expiresRaw && /^\d+$/.test(expiresRaw) ? Number(expiresRaw) : null;
    const expiresAtMs =
      signedAtMs !== null && expiresSec !== null ? signedAtMs + expiresSec * 1000 : null;

    const expiry = classifyByWindow({
      startMs: signedAtMs,
      expiresAtMs,
      durationSeconds: expiresSec,
      nowMs,
      longLivedThresholdSeconds,
    });
    const { maskedUrl, rawSignatures } = maskUrlSignatureParams(rawToken, [
      "X-Amz-Signature",
      "X-Amz-Security-Token",
    ]);

    return {
      ruleId: PRESIGNED_URL_RULE_IDS.AWS_PRESIGNED_URL,
      provider: "aws",
      providerLabel: "AWS Pre-Signed URL",
      rawToken,
      maskedToken: maskedUrl,
      rawSignatures,
      expiryState: expiry.state,
      severity: expiry.severity,
      expiryDetail: expiry.detail,
    };
  }

  if (awsAccessId && sigParam && !isSkippableSignature(sigParam, customPlaceholders)) {
    const expiresAtMs = parseExpiryTimestampMs(params.get("expires")?.value);
    const expiry = classifyByWindow({
      expiresAtMs,
      nowMs,
      longLivedThresholdSeconds,
    });
    const { maskedUrl, rawSignatures } = maskUrlSignatureParams(rawToken, ["Signature"]);
    return {
      ruleId: PRESIGNED_URL_RULE_IDS.AWS_PRESIGNED_URL,
      provider: "aws",
      providerLabel: "AWS Pre-Signed URL (SigV2)",
      rawToken,
      maskedToken: maskedUrl,
      rawSignatures,
      expiryState: expiry.state,
      severity: expiry.severity,
      expiryDetail: expiry.detail,
    };
  }

  // 2. Google Cloud Signed URL (V4 X-Goog-Signature or V2 GoogleAccessId + Signature)
  const googSig = params.get("x-goog-signature")?.value;
  const hasGoogCompanion =
    params.has("x-goog-algorithm") ||
    params.has("x-goog-credential") ||
    params.has("x-goog-date") ||
    params.has("x-goog-expires") ||
    params.has("x-goog-signedheaders");
  const googAccessId = params.get("googleaccessid")?.value;

  if (googSig && hasGoogCompanion && !isSkippableSignature(googSig, customPlaceholders)) {
    const signedAtMs = parseExpiryTimestampMs(params.get("x-goog-date")?.value);
    const expiresRaw = params.get("x-goog-expires")?.value;
    const expiresSec = expiresRaw && /^\d+$/.test(expiresRaw) ? Number(expiresRaw) : null;
    const expiresAtMs =
      signedAtMs !== null && expiresSec !== null ? signedAtMs + expiresSec * 1000 : null;

    const expiry = classifyByWindow({
      startMs: signedAtMs,
      expiresAtMs,
      durationSeconds: expiresSec,
      nowMs,
      longLivedThresholdSeconds,
    });
    const { maskedUrl, rawSignatures } = maskUrlSignatureParams(rawToken, ["X-Goog-Signature"]);

    return {
      ruleId: PRESIGNED_URL_RULE_IDS.GCP_SIGNED_URL,
      provider: "gcp",
      providerLabel: "Google Cloud Signed URL",
      rawToken,
      maskedToken: maskedUrl,
      rawSignatures,
      expiryState: expiry.state,
      severity: expiry.severity,
      expiryDetail: expiry.detail,
    };
  }

  if (googAccessId && sigParam && !isSkippableSignature(sigParam, customPlaceholders)) {
    const expiresAtMs = parseExpiryTimestampMs(params.get("expires")?.value);
    const expiry = classifyByWindow({
      expiresAtMs,
      nowMs,
      longLivedThresholdSeconds,
    });
    const { maskedUrl, rawSignatures } = maskUrlSignatureParams(rawToken, ["Signature"]);
    return {
      ruleId: PRESIGNED_URL_RULE_IDS.GCP_SIGNED_URL,
      provider: "gcp",
      providerLabel: "Google Cloud Signed URL (V2)",
      rawToken,
      maskedToken: maskedUrl,
      rawSignatures,
      expiryState: expiry.state,
      severity: expiry.severity,
      expiryDetail: expiry.detail,
    };
  }

  // 3. Azure Storage Shared Access Signature (SAS): requires `sig=` plus Azure SAS
  // fields (`sv=` YYYY-MM-DD or `SharedAccessSignature=` or `se=` paired with `sp=`/`sr=`/`ss=`).
  // Unrelated `?sig=...` URLs without Azure SAS metadata are explicitly NOT matched.
  const sasSig = params.get("sig")?.value;
  const sasSv = params.get("sv")?.value;
  const sasSe = params.get("se")?.value;
  const sasSt = params.get("st")?.value;
  const hasAzureSasVersion = Boolean(sasSv && /^\d{4}-\d{2}-\d{2}$/.test(sasSv.trim()));
  const hasAzureSasStructure =
    /^SharedAccessSignature=/i.test(rawToken) ||
    hasAzureSasVersion ||
    (params.has("se") &&
      (params.has("sp") || params.has("sr") || params.has("ss") || params.has("si")));

  if (sasSig && hasAzureSasStructure && !isSkippableSignature(sasSig, customPlaceholders)) {
    const startMs = parseExpiryTimestampMs(sasSt);
    const expiresAtMs = parseExpiryTimestampMs(sasSe);
    const expiry = classifyByWindow({
      startMs,
      expiresAtMs,
      nowMs,
      longLivedThresholdSeconds,
    });
    const { maskedUrl, rawSignatures } = maskUrlSignatureParams(rawToken, ["sig"]);
    return {
      ruleId: PRESIGNED_URL_RULE_IDS.AZURE_SAS_TOKEN,
      provider: "azure",
      providerLabel: "Azure Shared Access Signature (SAS)",
      rawToken,
      maskedToken: maskedUrl,
      rawSignatures,
      expiryState: expiry.state,
      severity: expiry.severity,
      expiryDetail: expiry.detail,
    };
  }

  return null;
}

/**
 * Evaluates changed files deterministically for committed AWS, GCP, and Azure
 * pre-signed storage URLs and SAS tokens (#2995).
 */
export function runPresignedUrlSecurityRules(
  fileChanges: readonly FileChange[],
  options: PresignedUrlRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "presignedUrls",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const nowMs = (options.now ?? new Date()).getTime();
  const longLivedThresholdSeconds =
    typeof options.longLivedThresholdSeconds === "number" && options.longLivedThresholdSeconds > 0
      ? options.longLivedThresholdSeconds
      : DEFAULT_LONG_LIVED_SECONDS;

  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    const lines = extractLines(file);
    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;

      const candidateTokens: string[] = [];
      URL_EXTRACT_RE.lastIndex = 0;
      let urlMatch: RegExpExecArray | null;
      while ((urlMatch = URL_EXTRACT_RE.exec(line.content)) !== null) {
        candidateTokens.push(urlMatch[0]!);
      }

      for (const tok of extractBareQuerySasTokens(line.content)) {
        if (!candidateTokens.some((existing) => existing.includes(tok))) {
          candidateTokens.push(tok);
        }
      }

      for (const rawTok of candidateTokens) {
        const detected = analyzeTokenCandidate(
          rawTok,
          nowMs,
          longLivedThresholdSeconds,
          customPlaceholders,
        );
        if (!detected || filter.isRuleDisabled(detected.ruleId)) continue;

        const dedupKey = `${file.filename}:${line.number}:${detected.ruleId}`;
        if (seenKeys.has(dedupKey)) continue;
        seenKeys.add(dedupKey);

        let maskedSnippet = line.content.trim().split(detected.rawToken).join(detected.maskedToken);
        for (const sigVal of detected.rawSignatures) {
          maskedSnippet = maskedSnippet.split(sigVal).join(maskSecretValue(sigVal));
        }
        maskedSnippet = maskFindingText(maskedSnippet);

        const remediation = [
          `1. Remove the committed ${detected.providerLabel} from \`${file.filename}\` (line ${line.number}) and generate short-lived signed URLs dynamically at runtime.`,
          `2. If this link is still valid or non-expiring, revoke the stored access policy or rotate the signing key / SAS credentials immediately.`,
        ].join("\n");

        const standardFp = computeFingerprint(
          repositoryId,
          file.filename,
          "Secret",
          `${detected.ruleId}:${detected.maskedToken}`,
        );
        const dynFp = computeDynamicFingerprint(
          repositoryId,
          file.filename,
          "Secret",
          `${detected.ruleId}:${detected.maskedToken}`,
        );

        findings.push({
          type: "Secret",
          severity: detected.severity,
          confidence: "HIGH",
          confidenceReason: `Deterministic ${detected.providerLabel} detection (${detected.expiryState})`,
          fileLocation: file.filename,
          lineStart: line.number,
          lineEnd: line.number,
          codeSnippet: maskedSnippet,
          description: `[${detected.ruleId}] (${detected.provider.toUpperCase()} / CWE-798) Committed ${detected.providerLabel} detected (${detected.expiryDetail}). Pre-signed URLs grant direct bearer access without additional credentials.\n\n${remediation}`,
          remediation,
          guidance: remediation,
          cwe: "CWE-798",
          matchedSignatures: [detected.ruleId],
          fingerprint: standardFp,
          dynamicFingerprint: dynFp.fingerprint,
        });
      }
    }
  }

  return findings;
}
