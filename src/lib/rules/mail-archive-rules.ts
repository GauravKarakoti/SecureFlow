/**
 * Deterministic PST, MBOX & EML Mail Archive Scanner (#3063)
 *
 * Mail archives frequently contain password reset links, magic login URLs,
 * authentication tokens, API credentials, and sensitive correspondence when
 * accidentally committed as test fixtures or debugging artifacts.
 *
 * Rules:
 *  1. `SEC_MAIL_ARCHIVE_ARTIFACT` (CWE-200): Flags any committed PST, MBOX, or EML
 *     mail archive detected by binary signature / header structure or extension,
 *     even when no secret token is found inside the body.
 *  2. `SEC_MAIL_ARCHIVE_SECRET` (CWE-312): Parses EML and MBOX messages, decodes
 *     `base64`, `quoted-printable`, `7bit`/`8bit`, and nested `multipart/*` /
 *     `message/rfc822` MIME text bodies within a configurable byte cap, and scans
 *     decoded bodies using `detectSecretsInAddedLines` plus password-reset link
 *     and credential token detectors—reporting findings with the `message index`.
 *
 * Size Guard:
 *  - Archives exceeding `maxArchiveBytes` (default 2 MiB) are skipped with a clear
 *    `SkippedMailArchiveRecord` notice instead of decoding multi-MB payloads.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import {
  detectSecretsInAddedLines,
  isPlaceholder,
  maskSecretValue,
  shannonEntropy,
} from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const MAIL_ARCHIVE_RULE_IDS = {
  ARCHIVE_ARTIFACT: "SEC_MAIL_ARCHIVE_ARTIFACT",
  ARCHIVE_SECRET: "SEC_MAIL_ARCHIVE_SECRET",
} as const;

export type MailArchiveRuleId = (typeof MAIL_ARCHIVE_RULE_IDS)[keyof typeof MAIL_ARCHIVE_RULE_IDS];

export type MailArchiveFormat = "pst" | "mbox" | "eml";

export const DEFAULT_MAX_MAIL_ARCHIVE_BYTES = 2 * 1024 * 1024; // 2 MiB
const MAX_MIME_RECURSION_DEPTH = 5;
const MAX_DECODED_BODY_LINES = 10000;
const HEADER_SNIFF_BYTES = 8192;

export interface MailArchiveRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
  /** Maximum byte budget per mail archive before skipping with a notice. Default 2 MiB. */
  maxArchiveBytes?: number;
}

export interface SkippedMailArchiveRecord {
  filename: string;
  format: MailArchiveFormat;
  reason: "oversized-mail-archive";
  totalBytes: number;
  limitBytes: number;
  notice: string;
}

export interface MailArchiveScanResult {
  findings: ScanFinding[];
  skippedArchives: SkippedMailArchiveRecord[];
}

interface RawMessageBlock {
  messageIndex: number;
  startLine: number; // 1-based line in raw archive
  lines: string[];
}

interface DecodedTextPart {
  messageIndex: number;
  contentType: string;
  archiveBodyStartLine: number;
  rawLineCount: number;
  lines: string[];
  isPlainDirectMapping: boolean;
}

const PST_EXTENSION_RE = /\.pst$/i;
const MBOX_EXTENSION_RE = /\.mbox$/i;
const EML_EXTENSION_RE = /\.eml$/i;

const MBOX_FROM_DELIMITER_RE =
  /^From (?:[^\s@]{1,120}@[^\s]{1,180}|MAILER-DAEMON|-) [^\r\n]{4,120}$/;

const RFC_HEADER_LINE_RE = /^([A-Za-z][A-Za-z0-9-]{0,40}):[ \t]*(.*)$/;

const EMAIL_ADDRESS_HINT_RE =
  /(?:<[^>\r\n@]{1,80}@[^>\r\n]{1,120}>|\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,24}\b)/;

const BOUNDARY_PARAM_RE = /boundary=(?:"([^"\r\n;]{1,120})"|([^\s;\r\n]{1,120}))/i;

const HTTP_URL_RE = /https?:\/\/[^\s"'<>)]{8,400}/gi;

const SENSITIVE_RESET_PATH_RE =
  /(?:reset|forgot|magic|verify|confirm|auth|invite|activate|callback|signin|login|oauth|session|token|otp)/i;

const SENSITIVE_QUERY_TOKEN_KEYS = new Set([
  "token",
  "reset_token",
  "resettoken",
  "auth_token",
  "authtoken",
  "access_token",
  "accesstoken",
  "magic_token",
  "verify_token",
  "session_token",
  "session",
  "secret",
  "api_key",
  "apikey",
  "code",
  "sig",
  "signature",
  "otp",
]);

const HIGH_SIGNAL_TOKEN_KEYS = new Set([
  "reset_token",
  "resettoken",
  "auth_token",
  "authtoken",
  "access_token",
  "accesstoken",
  "magic_token",
  "verify_token",
  "session_token",
  "api_key",
  "apikey",
  "secret",
]);

const SUPPLEMENTAL_MAIL_TOKEN_PATTERNS: readonly {
  name: string;
  severity: Severity;
  pattern: RegExp;
}[] = [
  {
    name: "Stripe Secret Key",
    severity: "CRITICAL",
    pattern: /\b(?:sk|rk)_(?:test|live)_[A-Za-z0-9]{12,128}\b/g,
  },
  {
    name: "Stripe Webhook Secret",
    severity: "CRITICAL",
    pattern: /\bwhsec_[A-Za-z0-9]{16,128}\b/g,
  },
  {
    name: "OpenAI / Anthropic API Key",
    severity: "CRITICAL",
    pattern: /\bsk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{20,160}\b/g,
  },
  {
    name: "Google API Key",
    severity: "HIGH",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    name: "GitLab Personal Access Token",
    severity: "CRITICAL",
    pattern: /\bglpat-[A-Za-z0-9_-]{16,100}\b/g,
  },
  {
    name: "npm Access Token",
    severity: "CRITICAL",
    pattern: /\bnpm_[A-Za-z0-9]{16,100}\b/g,
  },
  {
    name: "JWT",
    severity: "HIGH",
    pattern: /\beyJ[A-Za-z0-9_-]{10,120}\.[A-Za-z0-9_-]{10,180}\.[A-Za-z0-9_-]{10,180}\b/g,
  },
  {
    name: "Bearer Token",
    severity: "HIGH",
    pattern: /\bBearer[ \t]+([A-Za-z0-9\-._~+/]{12,180}={0,2})/gi,
  },
];

const CORE_EMAIL_HEADERS = new Set([
  "from",
  "to",
  "subject",
  "date",
  "message-id",
  "return-path",
  "delivered-to",
]);

const ALL_EMAIL_HEADERS = new Set([
  ...CORE_EMAIL_HEADERS,
  "cc",
  "bcc",
  "reply-to",
  "received",
  "mime-version",
  "content-type",
  "content-transfer-encoding",
  "x-mailer",
  "dkim-signature",
  "authentication-results",
]);

const ADDRESS_EMAIL_HEADERS = new Set([
  "from",
  "to",
  "cc",
  "reply-to",
  "return-path",
  "delivered-to",
]);

function extractRawArchivePayload(file: FileChange): {
  rawText: string;
  isBinaryDiffMarker: boolean;
} | null {
  if (typeof file.content === "string" && file.content.length > 0) {
    return { rawText: file.content, isBinaryDiffMarker: false };
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) return null;

  if (/^Binary files .+ differ$/m.test(patch) || /^GIT binary patch$/m.test(patch)) {
    return { rawText: patch, isBinaryDiffMarker: true };
  }

  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return {
          rawText: parsed.lines
            .filter((l) => l.kind === "added" || l.kind === "context")
            .map((l) => l.content)
            .join("\n"),
          isBinaryDiffMarker: false,
        };
      }
    } catch {
      // Fallback below
    }
  }

  return {
    rawText: patch
      .replace(/\r\n/g, "\n")
      .split("\n")
      .map((line) => (line.startsWith("+") && !line.startsWith("+++") ? line.slice(1) : line))
      .join("\n"),
    isBinaryDiffMarker: false,
  };
}

function hasPstSignature(headSlice: string, isPstExt: boolean): boolean {
  if (!headSlice.startsWith("!BDN")) return false;
  if (isPstExt) return true;
  // MS-PST spec: magic `!BDN` at offset 0 and `wMagicClient` = `SM` (bytes 8..9)
  // or binary header containing NUL / control bytes.
  if (headSlice.slice(8, 10) === "SM") return true;
  return headSlice.slice(0, 64).includes("\u0000");
}

function parseHeaderLinesFromBlock(lines: readonly string[]): {
  headers: Map<string, string>;
  bodyStartOffset: number;
} {
  const headers = new Map<string, string>();
  let lastKey = "";
  let i = 0;
  const maxHeaderLines = Math.min(lines.length, 80);

  for (; i < maxHeaderLines; i++) {
    const line = lines[i]!;
    if (line.trim() === "") {
      return { headers, bodyStartOffset: i + 1 };
    }
    if ((line.startsWith(" ") || line.startsWith("\t")) && lastKey) {
      headers.set(lastKey, `${headers.get(lastKey) ?? ""} ${line.trim()}`.trim());
      continue;
    }
    const m = RFC_HEADER_LINE_RE.exec(line);
    if (!m) {
      // Non-header line encountered before blank separator: stop header block
      break;
    }
    const key = m[1]!.toLowerCase();
    const val = (m[2] ?? "").trim();
    lastKey = key;
    const prev = headers.get(key);
    headers.set(key, prev ? `${prev}, ${val}` : val);
  }

  return { headers, bodyStartOffset: Math.min(i, lines.length) };
}

function countRecognisedEmailHeaders(headers: Map<string, string>): {
  coreCount: number;
  totalEmailHeaders: number;
  hasAddressLikeHeader: boolean;
} {
  let coreCount = 0;
  let totalEmailHeaders = 0;
  let hasAddressLikeHeader = false;

  for (const [key, value] of headers.entries()) {
    if (!ALL_EMAIL_HEADERS.has(key)) continue;
    totalEmailHeaders += 1;
    if (CORE_EMAIL_HEADERS.has(key)) {
      coreCount += 1;
    }
    if (ADDRESS_EMAIL_HEADERS.has(key) && EMAIL_ADDRESS_HINT_RE.test(value)) {
      hasAddressLikeHeader = true;
    }
  }

  return { coreCount, totalEmailHeaders, hasAddressLikeHeader };
}

export function detectMailArchiveFormat(
  filename: string,
  headText: string,
  isBinaryDiffMarker = false,
): MailArchiveFormat | null {
  const trimmedName = (filename || "").trim();
  const isPstExt = PST_EXTENSION_RE.test(trimmedName);
  const isMboxExt = MBOX_EXTENSION_RE.test(trimmedName);
  const isEmlExt = EML_EXTENSION_RE.test(trimmedName);

  // 1. PST signature check (`!BDN` magic bytes) or `.pst` file artifact
  if (hasPstSignature(headText, isPstExt)) {
    return "pst";
  }
  if (isPstExt && (isBinaryDiffMarker || headText.trim().length > 0)) {
    return "pst";
  }

  // Binary content without PST magic cannot be decoded as EML/MBOX
  if (headText.includes("\u0000")) {
    return null;
  }

  const headLines = headText.replace(/\r\n/g, "\n").split("\n").slice(0, 60);

  // 2. MBOX signature check (`From <sender> <timestamp>` + mail headers)
  let firstMboxIndex = -1;
  for (let i = 0; i < headLines.length; i++) {
    const trimmed = headLines[i]!.trim();
    if (!trimmed) continue;
    if (MBOX_FROM_DELIMITER_RE.test(headLines[i]!)) {
      firstMboxIndex = i;
    }
    break;
  }

  if (firstMboxIndex >= 0) {
    const { headers } = parseHeaderLinesFromBlock(headLines.slice(firstMboxIndex + 1));
    const stats = countRecognisedEmailHeaders(headers);
    if (stats.totalEmailHeaders >= 2 || isMboxExt) {
      return "mbox";
    }
  }

  if (isMboxExt) {
    const nonEmpty = headLines.filter((l) => l.trim().length > 0);
    if (nonEmpty.length > 0) {
      const { headers } = parseHeaderLinesFromBlock(headLines);
      const stats = countRecognisedEmailHeaders(headers);
      if (stats.totalEmailHeaders >= 1 || headLines.some((l) => MBOX_FROM_DELIMITER_RE.test(l))) {
        return "mbox";
      }
    }
  }

  // 3. EML header structure check (RFC 5322 headers)
  const { headers } = parseHeaderLinesFromBlock(headLines);
  const stats = countRecognisedEmailHeaders(headers);

  if (isEmlExt && stats.totalEmailHeaders >= 1) {
    return "eml";
  }

  // Extension-agnostic EML structure detection: require strong email envelope headers
  // (e.g., From/To/Subject/Date/Message-ID) with an email address or Message-ID hint
  // so source code, YAML, HTTP traces, or git patches do not false-positive.
  const hasMessageIdBracket = /^<[^>\r\n@]+@[^>\r\n]+>$/.test(headers.get("message-id") ?? "");
  if (
    stats.coreCount >= 2 &&
    stats.totalEmailHeaders >= 3 &&
    (stats.hasAddressLikeHeader || hasMessageIdBracket)
  ) {
    return "eml";
  }

  return null;
}

function decodeQuotedPrintable(rawText: string): string {
  // Strip soft line breaks `=\r\n` or `=\n` cleanly
  const unwrapped = rawText.replace(/=(?:\r\n|\n|\r)/g, "");
  const bytes: number[] = [];

  for (let i = 0; i < unwrapped.length; i++) {
    if (
      unwrapped[i] === "=" &&
      i + 2 < unwrapped.length &&
      /^[0-9A-Fa-f]{2}$/.test(unwrapped.slice(i + 1, i + 3))
    ) {
      bytes.push(Number.parseInt(unwrapped.slice(i + 1, i + 3), 16));
      i += 2;
      continue;
    }
    const ch = unwrapped.charCodeAt(i);
    if (ch <= 0x7f) {
      bytes.push(ch);
    } else {
      const encoded = Buffer.from(unwrapped[i]!, "utf8");
      for (const b of encoded) bytes.push(b);
    }
  }

  return Buffer.from(bytes).toString("utf8");
}

function decodeMimeTransferEncoding(
  rawBody: string,
  transferEncoding: string,
): {
  text: string;
  isDirectPlainMapping: boolean;
} {
  const enc = transferEncoding.trim().toLowerCase();
  if (enc === "base64") {
    const compact = rawBody.replace(/[\r\n\t ]+/g, "");
    if (!compact || !/^[A-Za-z0-9+/=]+$/.test(compact)) {
      return { text: rawBody, isDirectPlainMapping: true };
    }
    try {
      const buf = Buffer.from(compact, "base64");
      if (buf.includes(0)) {
        return { text: "", isDirectPlainMapping: false };
      }
      return { text: buf.toString("utf8"), isDirectPlainMapping: false };
    } catch {
      return { text: rawBody, isDirectPlainMapping: true };
    }
  }

  if (enc === "quoted-printable") {
    return { text: decodeQuotedPrintable(rawBody), isDirectPlainMapping: false };
  }

  return { text: rawBody, isDirectPlainMapping: true };
}

function isBinaryMimeContentType(contentType: string): boolean {
  const normalized = contentType.trim().toLowerCase();
  if (!normalized) return false;
  if (normalized.startsWith("text/") || normalized.startsWith("multipart/")) return false;
  if (normalized.startsWith("message/rfc822") || normalized.startsWith("application/json")) {
    return false;
  }
  return (
    normalized.startsWith("image/") ||
    normalized.startsWith("audio/") ||
    normalized.startsWith("video/") ||
    normalized.startsWith("font/") ||
    normalized.startsWith("application/")
  );
}

function splitMultipartParts(
  bodyLines: readonly string[],
  boundary: string,
  bodyStartArchiveLine: number,
): Array<{ startLine: number; lines: string[] }> {
  const openMarker = `--${boundary}`;
  const closeMarker = `--${boundary}--`;
  const parts: Array<{ startLine: number; lines: string[] }> = [];

  let currentLines: string[] | null = null;
  let currentStartLine = bodyStartArchiveLine;

  for (let i = 0; i < bodyLines.length; i++) {
    const trimmed = bodyLines[i]!.trimEnd();
    if (trimmed === closeMarker) {
      if (currentLines !== null) {
        parts.push({ startLine: currentStartLine, lines: currentLines });
      }
      break;
    }
    if (trimmed === openMarker) {
      if (currentLines !== null) {
        parts.push({ startLine: currentStartLine, lines: currentLines });
      }
      currentLines = [];
      currentStartLine = bodyStartArchiveLine + i + 1;
      continue;
    }
    if (currentLines !== null) {
      currentLines.push(bodyLines[i]!);
    }
  }

  return parts;
}

function extractDecodedPartsFromMessage(
  msgLines: readonly string[],
  msgStartLine: number,
  messageIndexState: { current: number; activeIndex: number },
  depth: number,
): DecodedTextPart[] {
  if (depth > MAX_MIME_RECURSION_DEPTH || msgLines.length === 0) return [];

  const { headers, bodyStartOffset } = parseHeaderLinesFromBlock(msgLines);
  const rawContentType = headers.get("content-type") ?? "text/plain";
  const mediaType = rawContentType.split(";")[0]!.trim().toLowerCase() || "text/plain";
  const transferEncoding = headers.get("content-transfer-encoding") ?? "7bit";
  const bodyLines = msgLines.slice(bodyStartOffset);
  const archiveBodyStartLine = Math.max(2, msgStartLine + bodyStartOffset);

  if (mediaType.startsWith("multipart/")) {
    const boundaryMatch = BOUNDARY_PARAM_RE.exec(rawContentType);
    const boundary = boundaryMatch?.[1] ?? boundaryMatch?.[2];
    if (boundary) {
      const subParts = splitMultipartParts(bodyLines, boundary, archiveBodyStartLine);
      const collected: DecodedTextPart[] = [];
      for (const sub of subParts) {
        collected.push(
          ...extractDecodedPartsFromMessage(sub.lines, sub.startLine, messageIndexState, depth + 1),
        );
      }
      return collected;
    }
  }

  if (mediaType === "message/rfc822") {
    const decodedNested = decodeMimeTransferEncoding(bodyLines.join("\n"), transferEncoding);
    if (!decodedNested.text.trim()) return [];
    messageIndexState.current += 1;
    const nestedIndex = messageIndexState.current;
    return extractDecodedPartsFromMessage(
      decodedNested.text.replace(/\r\n/g, "\n").split("\n"),
      decodedNested.isDirectPlainMapping ? archiveBodyStartLine : Math.max(2, archiveBodyStartLine),
      { current: nestedIndex, activeIndex: nestedIndex },
      depth + 1,
    ).map((p) => {
      // Keep outer sequential counter synced
      messageIndexState.current = Math.max(messageIndexState.current, p.messageIndex);
      return p;
    });
  }

  if (isBinaryMimeContentType(mediaType)) {
    return [];
  }

  const rawBodyText = bodyLines.join("\n");
  if (!rawBodyText.trim()) return [];

  const { text, isDirectPlainMapping } = decodeMimeTransferEncoding(rawBodyText, transferEncoding);
  if (!text.trim() || text.includes("\u0000")) return [];

  return [
    {
      messageIndex: messageIndexState.activeIndex,
      contentType: mediaType,
      archiveBodyStartLine,
      rawLineCount: Math.max(1, bodyLines.length),
      lines: text.replace(/\r\n/g, "\n").split("\n").slice(0, MAX_DECODED_BODY_LINES),
      isPlainDirectMapping: isDirectPlainMapping,
    },
  ];
}

function splitMessagesInArchive(rawText: string, format: "eml" | "mbox"): RawMessageBlock[] {
  const normalized = rawText.replace(/\r\n/g, "\n");
  const allLines = normalized.split("\n");

  if (format === "eml") {
    return [{ messageIndex: 0, startLine: 1, lines: allLines }];
  }

  const blocks: RawMessageBlock[] = [];
  let currentLines: string[] = [];
  let currentStartLine = 1;
  let seenFromDelimiter = false;

  for (let i = 0; i < allLines.length; i++) {
    const line = allLines[i]!;
    if (MBOX_FROM_DELIMITER_RE.test(line)) {
      if (seenFromDelimiter && currentLines.length > 0) {
        blocks.push({
          messageIndex: blocks.length,
          startLine: currentStartLine,
          lines: currentLines,
        });
      }
      seenFromDelimiter = true;
      currentLines = [];
      currentStartLine = i + 2; // Headers start on the line after `From `
      continue;
    }
    if (seenFromDelimiter || line.trim().length > 0) {
      currentLines.push(line);
    }
  }

  if (currentLines.length > 0) {
    blocks.push({
      messageIndex: blocks.length,
      startLine: currentStartLine,
      lines: currentLines,
    });
  }

  return blocks.length > 0 ? blocks : [{ messageIndex: 0, startLine: 1, lines: allLines }];
}

function mapDecodedLineToArchiveLine(part: DecodedTextPart, decodedLineNum: number): number {
  if (part.isPlainDirectMapping) {
    return Math.max(2, part.archiveBodyStartLine + (decodedLineNum - 1));
  }
  const offset = Math.min(Math.max(0, decodedLineNum - 1), Math.max(0, part.rawLineCount - 1));
  return Math.max(2, part.archiveBodyStartLine + offset);
}

function scanMailSpecificTokens(
  filename: string,
  part: DecodedTextPart,
  customPlaceholders: readonly string[],
  repositoryId: string,
): Array<{
  decodedLineNum: number;
  lineNumber: number;
  severity: Severity;
  kindLabel: string;
  maskedLine: string;
}> {
  const hits: Array<{
    decodedLineNum: number;
    lineNumber: number;
    severity: Severity;
    kindLabel: string;
    maskedLine: string;
  }> = [];

  for (let i = 0; i < part.lines.length; i++) {
    const lineText = part.lines[i]!;
    if (!lineText.trim()) continue;
    const decodedLineNum = i + 1;
    const archiveLine = mapDecodedLineToArchiveLine(part, decodedLineNum);

    // 1. Password reset / magic-link / signed callback URL tokens
    HTTP_URL_RE.lastIndex = 0;
    let urlMatch: RegExpExecArray | null;
    while ((urlMatch = HTTP_URL_RE.exec(lineText)) !== null) {
      const rawUrl = urlMatch[0]!.replace(/[.,;:]+$/, "");
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(rawUrl);
      } catch {
        continue;
      }

      const pathIsResetOrAuth = SENSITIVE_RESET_PATH_RE.test(parsedUrl.pathname);
      let matchedSecretParam: { key: string; value: string } | null = null;

      for (const [paramKey, paramValue] of parsedUrl.searchParams.entries()) {
        const lowerKey = paramKey.toLowerCase();
        if (!SENSITIVE_QUERY_TOKEN_KEYS.has(lowerKey)) continue;
        if (!HIGH_SIGNAL_TOKEN_KEYS.has(lowerKey) && !pathIsResetOrAuth) continue;
        if (paramValue.length < 12 || isPlaceholder(paramValue, [...customPlaceholders])) {
          continue;
        }
        // Avoid flagging obvious numeric pagination IDs or plain words without randomness
        if (/^\d+$/.test(paramValue) || shannonEntropy(paramValue) < 2.3) {
          continue;
        }
        matchedSecretParam = { key: paramKey, value: paramValue };
        break;
      }

      if (matchedSecretParam) {
        const maskedLine = lineText.replace(
          matchedSecretParam.value,
          maskSecretValue(matchedSecretParam.value),
        );
        hits.push({
          decodedLineNum,
          lineNumber: archiveLine,
          severity:
            HIGH_SIGNAL_TOKEN_KEYS.has(matchedSecretParam.key.toLowerCase()) || pathIsResetOrAuth
              ? "HIGH"
              : "MEDIUM",
          kindLabel: pathIsResetOrAuth
            ? `Password reset or authentication link token (\`${matchedSecretParam.key}\`)`
            : `Signed URL query token (\`${matchedSecretParam.key}\`)`,
          maskedLine: maskFindingText(maskedLine.trim()),
        });
        break;
      }
    }

    // 2. Supplemental provider keys, JWTs, and Bearer credentials inside email bodies
    for (const spec of SUPPLEMENTAL_MAIL_TOKEN_PATTERNS) {
      spec.pattern.lastIndex = 0;
      const m = spec.pattern.exec(lineText);
      if (!m) continue;
      const rawSecret = m[1] ?? m[0]!;
      if (isPlaceholder(rawSecret, [...customPlaceholders])) continue;
      const maskedLine = lineText.replace(rawSecret, maskSecretValue(rawSecret));
      void filename;
      void repositoryId;
      hits.push({
        decodedLineNum,
        lineNumber: archiveLine,
        severity: spec.severity,
        kindLabel: spec.name,
        maskedLine: maskFindingText(maskedLine.trim()),
      });
      break;
    }
  }

  return hits;
}

function buildMailArchiveRemediation(filename: string): string {
  return [
    `1. Remove committed mail archive \`${filename}\` from version control (\`git rm --cached ${filename}\`) and scrub Git history if it contains live reset links, tokens, or PII.`,
    `2. Add mail archive extensions to \`.gitignore\`:`,
    `   \`\`\`gitignore`,
    `   *.pst`,
    `   *.mbox`,
    `   *.eml`,
    `   \`\`\``,
    `3. Expire/rotate any leaked password reset links, session cookies, or API tokens present inside archived messages, and use synthetic redacted fixtures instead.`,
  ].join("\n");
}

/**
 * Inspects PST, MBOX, and EML mail archives, scans decoded EML/MBOX text bodies
 * with secret & reset-link detectors within a byte size cap, and returns
 * sensitive-artifact findings, secret findings (tagged with `message index`),
 * and skipped-archive notices for oversized archives (#3063).
 */
export function inspectMailArchives(
  fileChanges: readonly FileChange[],
  options: MailArchiveRuleOptions = {},
): MailArchiveScanResult {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "mailArchives",
  );
  if (filter.familyDisabled) {
    return { findings: [], skippedArchives: [] };
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const maxArchiveBytes =
    typeof options.maxArchiveBytes === "number" && options.maxArchiveBytes > 0
      ? options.maxArchiveBytes
      : DEFAULT_MAX_MAIL_ARCHIVE_BYTES;

  const findings: ScanFinding[] = [];
  const skippedArchives: SkippedMailArchiveRecord[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    const payload = extractRawArchivePayload(file);
    if (!payload) continue;

    const { rawText, isBinaryDiffMarker } = payload;
    const totalBytes = Buffer.byteLength(rawText, "utf8");
    const headSlice = rawText.slice(0, HEADER_SNIFF_BYTES);
    const format = detectMailArchiveFormat(file.filename, headSlice, isBinaryDiffMarker);
    if (!format) continue;

    if (totalBytes > maxArchiveBytes) {
      skippedArchives.push({
        filename: file.filename,
        format,
        reason: "oversized-mail-archive",
        totalBytes,
        limitBytes: maxArchiveBytes,
        notice: `Mail archive "${file.filename}" (${format.toUpperCase()}) skipped (${totalBytes} bytes exceeds ${maxArchiveBytes} byte cap).`,
      });
      continue;
    }

    const remediation = buildMailArchiveRemediation(file.filename);
    const messageBlocks = format === "pst" ? [] : splitMessagesInArchive(rawText, format);

    const decodedParts: DecodedTextPart[] = [];
    const messageIndexState = { current: 0, activeIndex: 0 };

    if (format !== "pst") {
      for (const block of messageBlocks) {
        messageIndexState.activeIndex = Math.max(
          block.messageIndex,
          messageIndexState.current === 0 && block.messageIndex === 0
            ? 0
            : messageIndexState.current + 1,
        );
        messageIndexState.current = Math.max(
          messageIndexState.current,
          messageIndexState.activeIndex,
        );
        decodedParts.push(
          ...extractDecodedPartsFromMessage(block.lines, block.startLine, messageIndexState, 0),
        );
      }
    }

    const messageCount =
      format === "pst"
        ? 0
        : Math.max(messageBlocks.length, ...decodedParts.map((p) => p.messageIndex + 1));

    // 1. Sensitive-artifact finding (always emitted for PST/MBOX/EML even without secrets)
    if (!filter.isRuleDisabled(MAIL_ARCHIVE_RULE_IDS.ARCHIVE_ARTIFACT)) {
      const artifactSnippet =
        format === "pst"
          ? `mail-archive format=PST (!BDN binary mailbox)`
          : `mail-archive format=${format.toUpperCase()} messages=${messageCount}`;
      const artifactSeverity: Severity = format === "pst" ? "HIGH" : "MEDIUM";
      const sigSuffix = `${MAIL_ARCHIVE_RULE_IDS.ARCHIVE_ARTIFACT}:${format}:${artifactSnippet}`;

      findings.push({
        type: "Misconfig",
        severity: artifactSeverity,
        confidence: "HIGH",
        confidenceReason: `Deterministic mail archive signature/header rule (${format.toUpperCase()})`,
        fileLocation: file.filename,
        lineStart: 1,
        lineEnd: 1,
        codeSnippet: artifactSnippet,
        description: `[${MAIL_ARCHIVE_RULE_IDS.ARCHIVE_ARTIFACT}] (CWE-200) Sensitive ${format.toUpperCase()} mail archive \`${file.filename}\` committed to repository${format === "pst" ? " (Outlook Personal Storage Table)" : ` (${messageCount} message${messageCount === 1 ? "" : "s"})`}. Mail archives commonly contain password reset links, authentication tokens, and personal data.\n\n${remediation}`,
        remediation,
        guidance: remediation,
        cwe: "CWE-200",
        matchedSignatures: [MAIL_ARCHIVE_RULE_IDS.ARCHIVE_ARTIFACT],
        fingerprint: computeFingerprint(repositoryId, file.filename, "Misconfig", sigSuffix),
        dynamicFingerprint: computeDynamicFingerprint(
          repositoryId,
          file.filename,
          "Misconfig",
          sigSuffix,
        ).fingerprint,
      });
    }

    // 2. Secret scan over decoded EML and MBOX text bodies
    if (format === "pst" || filter.isRuleDisabled(MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET)) {
      continue;
    }

    for (let partIdx = 0; partIdx < decodedParts.length; partIdx++) {
      const part = decodedParts[partIdx]!;
      const numberedLines = part.lines.map((content, idx) => ({
        number: idx + 1,
        content,
      }));

      // 2a. Existing shared deterministic secret detectors
      const coreMatches = detectSecretsInAddedLines(
        file.filename,
        numberedLines,
        [...customPlaceholders],
        repositoryId,
      );

      for (const base of coreMatches) {
        const decodedLineNum = base.lineStart ?? 1;
        const archiveLine = mapDecodedLineToArchiveLine(part, decodedLineNum);
        const dedupKey = `${file.filename}:${part.messageIndex}:p${partIdx}:d${decodedLineNum}`;
        if (seenKeys.has(dedupKey)) continue;
        seenKeys.add(dedupKey);

        const maskedSnippet = maskFindingText(base.codeSnippet || "");
        const taggedSnippet = `[message index ${part.messageIndex}] ${maskedSnippet}`;
        const sigInput = `${MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET}:msg${part.messageIndex}:${maskedSnippet}`;
        const sigDedupKey = `${file.filename}:${sigInput}`;
        if (seenKeys.has(sigDedupKey)) continue;
        seenKeys.add(sigDedupKey);

        findings.push({
          ...base,
          type: "Secret",
          severity: base.severity === "CRITICAL" ? "CRITICAL" : "HIGH",
          confidence: "HIGH",
          confidenceReason: `Deterministic mail archive secret scan (${format.toUpperCase()}, message index ${part.messageIndex})`,
          fileLocation: file.filename,
          lineStart: archiveLine,
          lineEnd: archiveLine,
          codeSnippet: taggedSnippet,
          description: `[${MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET}] (CWE-312) Secret detected in ${format.toUpperCase()} message index ${part.messageIndex} of \`${file.filename}\`: ${base.description}\n\n${remediation}`,
          remediation,
          guidance: remediation,
          cwe: "CWE-312",
          matchedSignatures: Array.from(
            new Set([MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET, ...(base.matchedSignatures ?? [])]),
          ),
          fingerprint: computeFingerprint(repositoryId, file.filename, "Secret", sigInput),
          dynamicFingerprint: computeDynamicFingerprint(
            repositoryId,
            file.filename,
            "Secret",
            sigInput,
          ).fingerprint,
        });
      }

      // 2b. Password reset link tokens and supplemental credentials in mail bodies
      const extraHits = scanMailSpecificTokens(
        file.filename,
        part,
        customPlaceholders,
        repositoryId,
      );
      for (const hit of extraHits) {
        const dedupKey = `${file.filename}:${part.messageIndex}:p${partIdx}:d${hit.decodedLineNum}`;
        if (seenKeys.has(dedupKey)) continue;
        seenKeys.add(dedupKey);

        const taggedSnippet = `[message index ${part.messageIndex}] ${hit.maskedLine}`;
        const sigInput = `${MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET}:msg${part.messageIndex}:${hit.maskedLine}`;
        const sigDedupKey = `${file.filename}:${sigInput}`;
        if (seenKeys.has(sigDedupKey)) continue;
        seenKeys.add(sigDedupKey);

        findings.push({
          type: "Secret",
          severity: hit.severity,
          confidence: "HIGH",
          confidenceReason: `Deterministic mail archive secret scan (${format.toUpperCase()}, message index ${part.messageIndex})`,
          fileLocation: file.filename,
          lineStart: hit.lineNumber,
          lineEnd: hit.lineNumber,
          codeSnippet: taggedSnippet,
          description: `[${MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET}] (CWE-312) ${hit.kindLabel} found in ${format.toUpperCase()} message index ${part.messageIndex} of \`${file.filename}\` (line ${hit.lineNumber}).\n\n${remediation}`,
          remediation,
          guidance: remediation,
          cwe: "CWE-312",
          matchedSignatures: [MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET],
          fingerprint: computeFingerprint(repositoryId, file.filename, "Secret", sigInput),
          dynamicFingerprint: computeDynamicFingerprint(
            repositoryId,
            file.filename,
            "Secret",
            sigInput,
          ).fingerprint,
        });
      }
    }
  }

  return { findings, skippedArchives };
}

/**
 * Convenience runner returning `ScanFinding[]` for the unified synchronous rule registry.
 */
export function runMailArchiveRules(
  fileChanges: readonly FileChange[],
  options: MailArchiveRuleOptions = {},
): ScanFinding[] {
  return inspectMailArchives(fileChanges, options).findings;
}
