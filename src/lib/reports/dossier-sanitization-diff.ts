export interface DossierSafetyViolation {
  code: "SCRIPT_TAG" | "INLINE_EVENT_HANDLER" | "JAVASCRIPT_URI" | "CSS_EXPRESSION";
  match: string;
}

export interface DossierSafetyReport {
  safe: boolean;
  violations: DossierSafetyViolation[];
}

export interface ExecutivePostureSnapshotInput {
  repositoryName?: string;
  riskScore?: number;
  vaultIntegrityPct?: number;
  severityCounts?: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
}

export type PostureDirection = "IMPROVED" | "STABLE" | "REGRESSED";

export interface ExecutivePostureDiffResult {
  scoreDelta: number;
  vaultIntegrityDelta: number;
  newCriticalDelta: number;
  severityDeltas: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  postureDirection: PostureDirection;
  previousScore: number;
  currentScore: number;
}

const SAFE_CSS_HEX_COLOR_RE = /^#[0-9a-fA-F]{3,8}$/;

const HTML_CSS_ESCAPE_MAP: Readonly<Record<string, string>> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
  "`": "&#96;",
  "\\": "&#92;",
  ";": "&#59;",
  "(": "&#40;",
  ")": "&#41;",
};

/**
 * Escapes HTML entities plus CSS/attribute breakout delimiters (`;`, `(`, `)`,
 * backticks, and backslashes) in a single pass so generated entity semicolons are
 * preserved intact.
 */
export function escapeReportHtmlAndCss(value: unknown): string {
  if (value === null || value === undefined) return "";
  return String(value).replace(/[&<>"'`\\;()]/g, (ch) => HTML_CSS_ESCAPE_MAP[ch] ?? ch);
}

/**
 * Validates CSS color strings strictly against hex palettes (`#RRGGBB`) so
 * inline CSS style properties cannot be broken out of into `url(...)` or properties.
 */
export function sanitizeReportCssColor(color: unknown, fallback = "#10B981"): string {
  const candidate = String(color ?? "").trim();
  return SAFE_CSS_HEX_COLOR_RE.test(candidate) ? candidate : fallback;
}

/**
 * Neutralizes CSV / spreadsheet formula injection triggers (`=`, `+`, `-`, `@`,
 * tab, CR — even after leading whitespace) while leaving negative numeric
 * scalars such as `-42` untouched.
 */
export function neutralizeSpreadsheetFormulaCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  const raw = String(value);
  if (!raw) return "";

  const trimmed = raw.trim();
  if (/^-\d+(?:\.\d+)?$/.test(trimmed)) {
    return raw;
  }

  const trimmedStart = raw.trimStart();
  if (/^[\t\r]/.test(raw) || /^[=+\-@]/.test(raw) || /^[=+\-@]/.test(trimmedStart)) {
    return `'${raw}`;
  }

  return raw;
}

/**
 * Scans rendered dossier HTML for unescaped active script vectors, inline DOM
 * event handlers inside live HTML tags (excluding the static
 * `onclick="window.print()"` toolbar button), `javascript:` URIs, and CSS
 * `expression(...)` / dangerous `url(...)` constructs.
 */
export function verifyRenderedDossierSafety(htmlOutput: string): DossierSafetyReport {
  const violations: DossierSafetyViolation[] = [];

  const scriptMatch = /<\s*script\b[^>]*>/i.exec(htmlOutput);
  if (scriptMatch) {
    violations.push({ code: "SCRIPT_TAG", match: scriptMatch[0] });
  }

  // Only inspect actual HTML open tags (`<tag ...>`) so escaped entity text
  // (`&lt;img src=x onerror=alert(1)&gt;`) does not trigger false positives.
  const openTags = htmlOutput.match(/<[a-zA-Z][^>]*>/g) ?? [];
  for (const tag of openTags) {
    const cleanedTag = tag.replace(/\bonclick\s*=\s*"window\.print\(\)"/gi, "");
    const handlerMatch = /\s(on[a-z]{2,32}\s*=)/i.exec(cleanedTag);
    if (handlerMatch) {
      violations.push({ code: "INLINE_EVENT_HANDLER", match: handlerMatch[1]! });
      break;
    }
  }

  for (const tag of openTags) {
    const jsUriMatch = /(?:href|src|action)\s*=\s*['"]?\s*javascript:/i.exec(tag);
    if (jsUriMatch) {
      violations.push({ code: "JAVASCRIPT_URI", match: jsUriMatch[0] });
      break;
    }
  }

  const styleBlocks =
    htmlOutput.match(/<style\b[^>]*>[\s\S]*?<\/style>|style\s*=\s*"[^"]*"|style\s*=\s*'[^']*'/gi) ??
    [];
  for (const styleBlock of styleBlocks) {
    const cssExprMatch = /expression\s*\(|url\s*\(\s*['"]?\s*(?:javascript:|data:text\/html)/i.exec(
      styleBlock,
    );
    if (cssExprMatch) {
      violations.push({ code: "CSS_EXPRESSION", match: cssExprMatch[0] });
      break;
    }
  }

  return {
    safe: violations.length === 0,
    violations,
  };
}

function extractCounts(snap: ExecutivePostureSnapshotInput): {
  critical: number;
  high: number;
  medium: number;
  low: number;
} {
  const critical = Math.max(0, Math.round(snap.severityCounts?.critical ?? snap.critical ?? 0));
  const high = Math.max(0, Math.round(snap.severityCounts?.high ?? snap.high ?? 0));
  const medium = Math.max(0, Math.round(snap.severityCounts?.medium ?? snap.medium ?? 0));
  const low = Math.max(0, Math.round(snap.severityCounts?.low ?? snap.low ?? 0));
  return { critical, high, medium, low };
}

function deriveRiskScore(
  snap: ExecutivePostureSnapshotInput,
  counts: { critical: number; high: number; medium: number; low: number },
): number {
  if (typeof snap.riskScore === "number" && Number.isFinite(snap.riskScore)) {
    return Math.min(100, Math.max(0, Math.round(snap.riskScore)));
  }
  return Math.min(
    100,
    Math.max(0, counts.critical * 25 + counts.high * 10 + counts.medium * 3 + counts.low),
  );
}

function deriveIntegrityPct(
  snap: ExecutivePostureSnapshotInput,
  counts: { critical: number; high: number; medium: number; low: number },
): number {
  if (typeof snap.vaultIntegrityPct === "number" && Number.isFinite(snap.vaultIntegrityPct)) {
    return Math.min(100, Math.max(0, Math.round(snap.vaultIntegrityPct)));
  }
  return Math.max(
    0,
    Math.min(100, 100 - (counts.critical * 20 + counts.high * 8 + counts.medium * 2)),
  );
}

/**
 * Computes integer-exact period-over-period executive posture comparison without
 * floating-point drift across risk score, vault integrity, and severity buckets.
 */
export function compareExecutivePostureSnapshots(
  previous: ExecutivePostureSnapshotInput,
  current: ExecutivePostureSnapshotInput,
): ExecutivePostureDiffResult {
  const prevCounts = extractCounts(previous);
  const currCounts = extractCounts(current);

  const previousScore = deriveRiskScore(previous, prevCounts);
  const currentScore = deriveRiskScore(current, currCounts);
  const prevIntegrity = deriveIntegrityPct(previous, prevCounts);
  const currIntegrity = deriveIntegrityPct(current, currCounts);

  const scoreDelta = currentScore - previousScore;
  const vaultIntegrityDelta = currIntegrity - prevIntegrity;
  const newCriticalDelta = currCounts.critical - prevCounts.critical;

  const severityDeltas = {
    critical: currCounts.critical - prevCounts.critical,
    high: currCounts.high - prevCounts.high,
    medium: currCounts.medium - prevCounts.medium,
    low: currCounts.low - prevCounts.low,
  };

  let postureDirection: PostureDirection = "STABLE";
  if (newCriticalDelta > 0 || scoreDelta > 0 || vaultIntegrityDelta < 0) {
    postureDirection = "REGRESSED";
  } else if (newCriticalDelta < 0 || scoreDelta < 0 || vaultIntegrityDelta > 0) {
    postureDirection = "IMPROVED";
  }

  return {
    scoreDelta,
    vaultIntegrityDelta,
    newCriticalDelta,
    severityDeltas,
    postureDirection,
    previousScore,
    currentScore,
  };
}
