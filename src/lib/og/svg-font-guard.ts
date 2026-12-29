export const MAX_FONT_BYTES = 25 * 1024 * 1024; // 25 MiB

export type DetectedFontFormat = "ttf" | "otf" | "woff" | "woff2" | "unknown";

export interface FontValidationResult {
  valid: boolean;
  format: DetectedFontFormat;
  byteLength: number;
  reason?: string;
}

export interface SafeHeistSvgCardInput {
  project: string;
  alias: string;
  score: number;
  rank?: string;
  findingsCount?: string;
  stolen?: string;
  theme: "heist" | "glitch";
  timestamp: string;
  width?: number;
  height?: number;
}

const SVG_INJECTION_PATTERNS: readonly RegExp[] = [
  /<\s*script\b/i,
  /<\s*foreignObject\b/i,
  /<\s*iframe\b/i,
  /on(?:load|error|click|mouseover|focus|animationstart)\s*=/i,
  /(?:javascript|vbscript|data\s*:\s*text\/html)\s*:/i,
];

/**
 * Detects common SVG/XSS injection vectors such as `<script>`, `<foreignObject>`,
 * inline event handlers, and dangerous URI schemes.
 */
export function containsSvgInjectionVector(raw: string): boolean {
  if (!raw) return false;
  return SVG_INJECTION_PATTERNS.some((pattern) => pattern.test(raw));
}

const DANGEROUS_TAG_RE = /^<\s*(?:script|foreignObject|iframe)\b/i;
const TAG_EVENT_HANDLER_RE =
  /(?:^|\s)on(?:load|error|click|mouseover|focus|animationstart)\s*=/i;
const DANGEROUS_HREF_RE =
  /(?:^|\s)(?:xlink:)?href\s*=\s*["']?\s*(?:javascript|vbscript|data\s*:\s*text\/html)\s*:/i;

/**
 * Verifies an already-rendered SVG document contains no active/unescaped
 * script elements, inline tag event handlers, or dangerous URI attributes.
 */
export function containsActiveSvgMarkupVector(svg: string): boolean {
  if (!svg) return false;
  const tags = svg.match(/<[^>]+>/g) ?? [];
  for (const tag of tags) {
    if (DANGEROUS_TAG_RE.test(tag)) return true;
    if (DANGEROUS_HREF_RE.test(tag)) return true;
    const strippedQuotes = tag.replace(/"[^"]*"|'[^']*'/g, '""');
    if (TAG_EVENT_HANDLER_RE.test(strippedQuotes)) return true;
  }
  return false;
}

/**
 * Escapes untrusted text safely for inclusion inside XML/SVG text nodes and attributes,
 * stripping non-printable ASCII/Unicode control characters.
 */
export function escapeSvgText(raw: string): string {
  const cleaned = raw
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g, " ")
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g, "")
    .trim();

  return cleaned
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Renders an SVG-injection-safe OpenGraph heist card string (`1200x630` by default)
 * with XML-escaped dynamic fields and bounded numeric score geometry.
 */
export function renderSafeHeistSvgMarkup(input: SafeHeistSvgCardInput): string {
  const width = Math.max(320, Math.min(2400, Math.round(input.width ?? 1200)));
  const height = Math.max(200, Math.min(1400, Math.round(input.height ?? 630)));
  const clampedScore = Number.isFinite(input.score)
    ? Math.max(0, Math.min(100, Math.round(input.score)))
    : 0;

  const isGlitch = input.theme === "glitch";
  const bg = isGlitch ? "#04130a" : "#0b0f17";
  const accent = isGlitch ? "#22c55e" : "#f43f5e";
  const textPrimary = "#f8fafc";
  const textMuted = "#94a3b8";

  const safeProject = escapeSvgText(input.project);
  const safeAlias = escapeSvgText(input.alias);
  const safeTimestamp = escapeSvgText(input.timestamp);
  const safeRank = input.rank ? escapeSvgText(input.rank) : null;
  const safeFindings = input.findingsCount ? escapeSvgText(input.findingsCount) : null;
  const safeStolen = input.stolen ? escapeSvgText(input.stolen) : null;

  const barWidth = Math.round(((width - 160) * clampedScore) / 100);

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="${safeProject}">`,
    `<rect width="${width}" height="${height}" fill="${bg}" />`,
    `<rect x="40" y="40" width="${width - 80}" height="${height - 80}" rx="20" fill="#111827" stroke="${accent}" stroke-width="2" />`,
    `<text x="80" y="130" font-family="Orbitron, sans-serif" font-size="44" font-weight="700" fill="${textPrimary}">${safeProject}</text>`,
    `<text x="80" y="185" font-family="Orbitron, sans-serif" font-size="24" fill="${accent}">OPERATOR: ${safeAlias}</text>`,
    `<text x="80" y="290" font-family="Orbitron, sans-serif" font-size="76" font-weight="700" fill="${textPrimary}">SCORE ${clampedScore}</text>`,
    safeRank
      ? `<text x="${width - 180}" y="290" font-family="Orbitron, sans-serif" font-size="72" font-weight="700" fill="${accent}">${safeRank}</text>`
      : "",
    `<rect x="80" y="340" width="${width - 160}" height="18" rx="9" fill="#1e293b" />`,
    `<rect x="80" y="340" width="${barWidth}" height="18" rx="9" fill="${accent}" />`,
    safeFindings
      ? `<text x="80" y="430" font-family="Orbitron, sans-serif" font-size="24" fill="${textPrimary}">FINDINGS: ${safeFindings}</text>`
      : "",
    safeStolen
      ? `<text x="80" y="475" font-family="Orbitron, sans-serif" font-size="24" fill="${textMuted}">EXPOSURE: ${safeStolen}</text>`
      : "",
    `<text x="80" y="${height - 75}" font-family="Orbitron, sans-serif" font-size="20" fill="${textMuted}">${safeTimestamp}</text>`,
    `</svg>`,
  ]
    .filter(Boolean)
    .join("");
}

/**
 * Inspects leading magic bytes of a binary font buffer to classify TTF, OTF, WOFF, or WOFF2.
 */
export function detectFontFormat(bytes: Uint8Array): DetectedFontFormat {
  if (bytes.byteLength < 4) return "unknown";
  const b0 = bytes[0];
  const b1 = bytes[1];
  const b2 = bytes[2];
  const b3 = bytes[3];

  // TrueType sfnt (0x00010000) or Apple 'true'
  if (
    (b0 === 0x00 && b1 === 0x01 && b2 === 0x00 && b3 === 0x00) ||
    (b0 === 0x74 && b1 === 0x72 && b2 === 0x75 && b3 === 0x65)
  ) {
    return "ttf";
  }
  // OpenType CFF 'OTTO'
  if (b0 === 0x4f && b1 === 0x54 && b2 === 0x54 && b3 === 0x4f) {
    return "otf";
  }
  // WOFF 'wOFF'
  if (b0 === 0x77 && b1 === 0x4f && b2 === 0x46 && b3 === 0x46) {
    return "woff";
  }
  // WOFF2 'wOF2'
  if (b0 === 0x77 && b1 === 0x4f && b2 === 0x46 && b3 === 0x32) {
    return "woff2";
  }
  return "unknown";
}

/**
 * Validates that a loaded font ArrayBuffer is non-empty, within size bounds,
 * and not an HTML/SVG/JSON error response masquerading as font bytes.
 */
export function validateFontBinaryPayload(
  buffer: ArrayBuffer,
  options: { requireKnownMagic?: boolean; maxBytes?: number } = {},
): FontValidationResult {
  const maxBytes = options.maxBytes ?? MAX_FONT_BYTES;
  const byteLength = buffer.byteLength;

  if (byteLength === 0) {
    return {
      valid: false,
      format: "unknown",
      byteLength,
      reason: "Font payload is empty (0 bytes).",
    };
  }

  if (byteLength > maxBytes) {
    return {
      valid: false,
      format: "unknown",
      byteLength,
      reason: `Font payload (${byteLength} bytes) exceeds maximum allowed ${maxBytes} bytes.`,
    };
  }

  const bytes = new Uint8Array(buffer);
  const headText = Buffer.from(bytes.subarray(0, Math.min(64, bytes.byteLength)))
    .toString("utf8")
    .trimStart()
    .toLowerCase();

  if (
    headText.startsWith("<!doctype") ||
    headText.startsWith("<html") ||
    headText.startsWith("<svg") ||
    headText.startsWith("<?xml") ||
    headText.startsWith('{"error"')
  ) {
    return {
      valid: false,
      format: "unknown",
      byteLength,
      reason: "Font payload contains HTML/XML/JSON markup instead of binary font data.",
    };
  }

  const format = detectFontFormat(bytes);
  if (options.requireKnownMagic && format === "unknown") {
    return {
      valid: false,
      format,
      byteLength,
      reason: "Font binary failed SFNT/WOFF/WOFF2 magic-header verification.",
    };
  }

  return {
    valid: true,
    format,
    byteLength,
  };
}
