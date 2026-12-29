/**
 * Deterministic Finding Risk Scoring & Context Signals (#3265)
 *
 * Computes a bounded 0–100 risk score per finding by combining the rule's
 * canonical severity weight with deterministic context signals while always
 * keeping the finding's original `severity` intact and visible.
 *
 * Documented formula (clamped to [0, 100]):
 *   riskScore = clamp(
 *     SEVERITY_BASE_SCORE[normalizedSeverity]
 *     + (PUBLIC_ROUTE_EXPOSURE   ? +15 : 0)
 *     + (MISSING_AUTH_MIDDLEWARE ? +15 : 0)
 *     + (AUTH_MIDDLEWARE_PRESENT ? -10 : 0)
 *     + (CHANGED_CODE_DEPENDENCY ? +10 : 0)
 *     + (TEST_OR_EXAMPLE_PATH    ? -25 : 0),
 *     0,
 *     100,
 *   )
 *
 * Documented stable ordering (`compareFindingsByRisk`):
 *   1. `riskScore` descending
 *   2. Original `severityRank` ascending (CRITICAL -> HIGH -> MEDIUM -> LOW -> NONE)
 *   3. Non-shadow findings before shadow-mode findings
 *   4. Normalized `fileLocation` ascending (locale-independent code-point order)
 *   5. `lineStart` ascending (findings without lines last)
 *   6. `type` ascending, then `fingerprint` ascending, then original index
 */

import { isShadowFinding } from "@/lib/policies/enforcement-mode";
import { normalizeSeverity, parseSeverity, severityRank, type Severity } from "@/lib/severity";

export type RiskSignalId =
  | "SEVERITY_BASE"
  | "PUBLIC_ROUTE_EXPOSURE"
  | "MISSING_AUTH_MIDDLEWARE"
  | "AUTH_MIDDLEWARE_PRESENT"
  | "CHANGED_CODE_DEPENDENCY"
  | "TEST_OR_EXAMPLE_PATH";

export interface RiskSignalContribution {
  id: RiskSignalId;
  label: string;
  delta: number;
  reason: string;
}

export interface FindingRiskAssessment {
  score: number;
  baseScore: number;
  severity: Severity;
  signals: RiskSignalContribution[];
}

export interface RiskFileChange {
  filename: string;
  patch?: string;
  content?: string;
}

export interface RiskScoringContext {
  changedFiles?: readonly RiskFileChange[];
}

export interface RiskAssessableFinding {
  type?: unknown;
  severity?: unknown;
  description?: unknown;
  explanation?: unknown;
  fileLocation?: unknown;
  codeSnippet?: unknown;
  lineStart?: unknown;
  lineEnd?: unknown;
  fingerprint?: unknown;
  matchedSignatures?: unknown;
  ruleId?: unknown;
  isShadow?: unknown;
  complianceTags?: unknown;
  packageName?: unknown;
  importLocationKind?: unknown;
  isImportedInChangedCode?: unknown;
  riskScore?: unknown;
  riskSignals?: unknown;
}

export const SEVERITY_BASE_SCORE: Readonly<Record<Severity, number>> = {
  CRITICAL: 80,
  HIGH: 60,
  MEDIUM: 40,
  LOW: 20,
  NONE: 0,
};

export const RISK_SIGNAL_DELTAS: Readonly<Record<Exclude<RiskSignalId, "SEVERITY_BASE">, number>> =
  {
    PUBLIC_ROUTE_EXPOSURE: 15,
    MISSING_AUTH_MIDDLEWARE: 15,
    AUTH_MIDDLEWARE_PRESENT: -10,
    CHANGED_CODE_DEPENDENCY: 10,
    TEST_OR_EXAMPLE_PATH: -25,
  };

export const RISK_CONTEXT_TAG_PREFIX = "risk-ctx:";

const TEST_OR_EXAMPLE_PATH_RE =
  /(?:^|\/)(?:__tests__|tests?|spec|specs|__mocks__|__fixtures__|fixtures?|mocks?|e2e|cypress|playwright|examples?|samples?|demos?|docs?|stories|storybook|playground|benchmarks?)(?:\/|$)|\.(?:test|spec|stories|story)\.[cm]?[jt]sx?$|(?:^|\/)test_[^/]+\.py$|_test\.(?:go|py|rs|rb|ts|js)$|(?:Test|Spec)\.(?:java|kt|scala|rb|cs)$|\.(?:example|sample)\./i;

const ROUTE_PATH_RE =
  /(?:^|\/)(?:src\/)?(?:app\/)?api\/|(?:^|\/)(?:pages\/api|routes?|controllers?|handlers?|endpoints?)\/|route\.[cm]?[jt]sx?$|views\.py$|urls\.py$/i;

const ROUTE_DECLARATION_RE =
  /\b(?:app|router|fastify|server|bp|blueprint)\.(?:get|post|put|patch|delete|all|route|ws)\s*\(|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|@(?:app|router|bp|blueprint)\.(?:route|get|post|put|patch|delete)\b|@api_view\b|\burlpatterns\b|(?:^|[\s/*])(?:@public|public[_-]route|allow[_-]unauthenticated)\b/im;

const MISSING_AUTH_RULE_RE =
  /\b(?:SEC_ROUTE_MISSING_AUTH_(?:NODE|PYTHON)|SEC_WEBSOCKET_(?:NO_ORIGIN_CHECK|NO_AUTH)|missing auth(?:entication)?|without authenticating|unauthenticated(?:ly)?)\b/i;

const AUTH_MIDDLEWARE_RE =
  /\b(?:requireAuth|authenticate|authenticateToken|verifyToken|verifyJwt|isAuthenticated|ensureAuthenticated|requireUser|requireSession|requireAdmin|requireRole|authMiddleware|withAuth|protect|getServerSession|getSession|currentUser|checkAuth|validateSession|authorize|passport\.authenticate|expressjwt|jwtVerify|verifyClient|login_required|auth_required|jwt_required|token_required|permission_required|requires_auth|authenticated|get_current_user|verify_token|require_auth|clerkMiddleware|requireAdminSession)\b|\b(?:Depends|Security)\s*\(\s*(?:get_current_user|require_?[a-z0-9_]*|verify_?[a-z0-9_]*|auth[a-z0-9_]*)/i;

const MANIFEST_BASENAME_RE =
  /^(?:package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|requirements(?:\.[^.]+)?\.txt|Pipfile(?:\.lock)?|poetry\.lock|go\.mod|go\.sum|Cargo\.(?:toml|lock)|Gemfile(?:\.lock)?|pom\.xml)$/i;

function normalizePathSlashes(raw: unknown): string {
  if (typeof raw !== "string") return "";
  return raw
    .trim()
    .replace(/\\/g, "/")
    .replace(/:\d+(?::\d+)?$/, "")
    .replace(/^(?:\.\/)+/, "")
    .replace(/^\/+/, "");
}

function stripExtension(pathStr: string): string {
  return pathStr.replace(/\.(?:[cm]?[jt]sx?|py|go|rs|rb|java|kt|scala)$/i, "");
}

function extractAddedDiffLines(patch: string): string {
  const lines: string[] = [];
  for (const line of patch.split(/\r?\n/)) {
    if (line.startsWith("+++") || line.startsWith("---")) continue;
    if (line.startsWith("+")) lines.push(line.slice(1));
  }
  return lines.join("\n");
}

function extractFileTextForContext(file: RiskFileChange): string {
  if (typeof file.content === "string" && file.content.trim().length > 0) {
    return file.content;
  }
  const patch = file.patch ?? "";
  if (!patch.trim()) return "";
  const lines = patch.split(/\r?\n/);
  const isDiff =
    patch.includes("@@") ||
    lines.some(
      (l) =>
        (l.startsWith("+") && !l.startsWith("+++")) || l.startsWith("--- ") || l.startsWith("+++ "),
    );
  if (!isDiff) return patch;
  return lines
    .filter(
      (l) =>
        !l.startsWith("@@") && !l.startsWith("---") && !l.startsWith("+++") && !l.startsWith("-"),
    )
    .map((l) => (l.startsWith("+") || l.startsWith(" ") ? l.slice(1) : l))
    .join("\n");
}

function extractNearbyContextWindow(text: string, lineStart: unknown): string {
  if (!text) return "";
  const lines = text.split(/\r?\n/);
  const parsedLine =
    typeof lineStart === "number" && Number.isFinite(lineStart) && lineStart > 0
      ? Math.floor(lineStart)
      : null;
  if (parsedLine === null || lines.length <= 80) {
    return text;
  }
  const headerSlice = lines.slice(0, 25);
  const start = Math.max(0, parsedLine - 30);
  const end = Math.min(lines.length, parsedLine + 30);
  return [...headerSlice, ...lines.slice(start, end)].join("\n");
}

function collectJsAndPyImportsFromText(text: string): string[] {
  const specifiers: string[] = [];
  const patterns = [
    /(?:import|export)\s+[^'"`\n;]*?\s+from\s+["']([^"']+)["']/g,
    /(?:^|[\s;])import\s+["']([^"']+)["']/g,
    /\brequire\s*\(\s*["']([^"']+)["']\s*\)/g,
    /^[ \t]*from[ \t]+([A-Za-z0-9_.-]+)[ \t]+import/gm,
    /^[ \t]*import[ \t]+([A-Za-z0-9_.-]+)/gm,
  ];
  for (const rx of patterns) {
    rx.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rx.exec(text)) !== null) {
      if (m[1]) specifiers.push(m[1]);
    }
  }
  return specifiers;
}

function packageRootName(specifier: string): string {
  if (specifier.startsWith("@")) {
    const [scope, pkg] = specifier.split("/");
    return pkg ? `${scope}/${pkg}` : specifier;
  }
  return specifier.split("/")[0] ?? specifier;
}

function doesImportTargetMatchFindingFile(
  importerPath: string,
  specifier: string,
  findingPathNoExt: string,
): boolean {
  if (!findingPathNoExt) return false;
  if (specifier.startsWith("./") || specifier.startsWith("../")) {
    const importerDir = importerPath.includes("/")
      ? importerPath.slice(0, importerPath.lastIndexOf("/"))
      : "";
    const parts = (importerDir ? importerDir.split("/") : []).concat(specifier.split("/"));
    const resolved: string[] = [];
    for (const part of parts) {
      if (!part || part === ".") continue;
      if (part === "..") resolved.pop();
      else resolved.push(part);
    }
    const resolvedPath = stripExtension(resolved.join("/")).replace(/\/index$/, "");
    const targetTrimmed = findingPathNoExt.replace(/\/index$/, "");
    return resolvedPath === targetTrimmed;
  }
  if (specifier.startsWith("@/")) {
    const aliasTarget = stripExtension(`src/${specifier.slice(2)}`).replace(/\/index$/, "");
    const targetTrimmed = findingPathNoExt.replace(/\/index$/, "");
    return aliasTarget === targetTrimmed || targetTrimmed.endsWith(`/${aliasTarget}`);
  }
  const pyStyle = specifier.replace(/\./g, "/");
  return findingPathNoExt === pyStyle || findingPathNoExt.endsWith(`/${pyStyle}`);
}

function detectChangedCodeDependency(
  finding: RiskAssessableFinding,
  normalizedFile: string,
  context?: RiskScoringContext,
): { matched: boolean; reason?: string } {
  if (finding.isImportedInChangedCode === true || finding.importLocationKind === "changed") {
    return {
      matched: true,
      reason: "Package or helper is imported in changed pull request code",
    };
  }

  const desc = typeof finding.description === "string" ? finding.description : "";
  const expl = typeof finding.explanation === "string" ? finding.explanation : "";
  if (/\[imported in changed(?:\s+diff)?\]|\(imported in changed\b/i.test(`${desc} ${expl}`)) {
    return {
      matched: true,
      reason: "Vulnerable dependency is imported in changed pull request code",
    };
  }

  const changedFiles = context?.changedFiles;
  if (!changedFiles || changedFiles.length === 0 || !normalizedFile) {
    return { matched: false };
  }

  const basename = normalizedFile.split("/").pop() ?? normalizedFile;
  const isManifest = MANIFEST_BASENAME_RE.test(basename);

  if (isManifest) {
    const explicitPkg =
      typeof finding.packageName === "string" ? finding.packageName.trim().toLowerCase() : "";
    const importedPkgs = new Set<string>();
    for (const cf of changedFiles) {
      const cfNorm = normalizePathSlashes(cf.filename);
      const cfBase = cfNorm.split("/").pop() ?? cfNorm;
      if (MANIFEST_BASENAME_RE.test(cfBase)) continue;
      const sourceText = cf.patch ? extractAddedDiffLines(cf.patch) : (cf.content ?? "");
      for (const spec of collectJsAndPyImportsFromText(sourceText)) {
        if (!spec.startsWith(".")) {
          importedPkgs.add(packageRootName(spec).toLowerCase());
        }
      }
    }
    if (explicitPkg && importedPkgs.has(explicitPkg)) {
      return {
        matched: true,
        reason: `Changed source imports dependency \`${explicitPkg}\``,
      };
    }
    const candidateText =
      `${desc} ${expl} ${typeof finding.codeSnippet === "string" ? finding.codeSnippet : ""}`.toLowerCase();
    for (const pkg of importedPkgs) {
      if (pkg.length >= 2 && candidateText.includes(pkg)) {
        return {
          matched: true,
          reason: `Changed source imports dependency \`${pkg}\``,
        };
      }
    }
    return { matched: false };
  }

  const findingNoExt = stripExtension(normalizedFile);
  for (const cf of changedFiles) {
    const cfNorm = normalizePathSlashes(cf.filename);
    if (!cfNorm || cfNorm === normalizedFile) continue;
    const cfBase = cfNorm.split("/").pop() ?? cfNorm;
    if (MANIFEST_BASENAME_RE.test(cfBase)) continue;
    const sourceText = cf.patch
      ? extractAddedDiffLines(cf.patch) || extractFileTextForContext(cf)
      : (cf.content ?? "");
    const specs = collectJsAndPyImportsFromText(sourceText);
    for (const spec of specs) {
      if (doesImportTargetMatchFindingFile(cfNorm, spec, findingNoExt)) {
        return {
          matched: true,
          reason: `Imported by changed file \`${cfNorm}\``,
        };
      }
    }
  }

  return { matched: false };
}

export function extractPersistedRiskContextSignals(
  complianceTags: unknown,
): ReadonlySet<Exclude<RiskSignalId, "SEVERITY_BASE">> {
  const out = new Set<Exclude<RiskSignalId, "SEVERITY_BASE">>();
  if (!Array.isArray(complianceTags)) return out;
  for (const raw of complianceTags) {
    if (typeof raw !== "string" || !raw.startsWith(RISK_CONTEXT_TAG_PREFIX)) continue;
    const id = raw.slice(RISK_CONTEXT_TAG_PREFIX.length);
    if (
      id === "PUBLIC_ROUTE_EXPOSURE" ||
      id === "MISSING_AUTH_MIDDLEWARE" ||
      id === "AUTH_MIDDLEWARE_PRESENT" ||
      id === "CHANGED_CODE_DEPENDENCY" ||
      id === "TEST_OR_EXAMPLE_PATH"
    ) {
      out.add(id);
    }
  }
  return out;
}

export function riskContextComplianceTags(
  signals: readonly RiskSignalContribution[] | undefined,
): string[] {
  if (!Array.isArray(signals)) return [];
  const tags: string[] = [];
  for (const sig of signals) {
    if (
      sig.id === "CHANGED_CODE_DEPENDENCY" ||
      sig.id === "PUBLIC_ROUTE_EXPOSURE" ||
      sig.id === "AUTH_MIDDLEWARE_PRESENT"
    ) {
      tags.push(`${RISK_CONTEXT_TAG_PREFIX}${sig.id}`);
    }
  }
  return tags;
}

/**
 * Computes a deterministic 0–100 risk score and itemized signal breakdown for a
 * single finding without mutating or overwriting its original rule severity.
 */
export function computeFindingRiskAssessment(
  finding: RiskAssessableFinding,
  context?: RiskScoringContext,
): FindingRiskAssessment {
  const severity = normalizeSeverity(finding.severity, "MEDIUM");
  const baseScore = SEVERITY_BASE_SCORE[severity];
  const normalizedFile = normalizePathSlashes(finding.fileLocation);
  const persistedSignals = extractPersistedRiskContextSignals(finding.complianceTags);

  const matchingChangedFile = context?.changedFiles?.find(
    (cf) => normalizePathSlashes(cf.filename) === normalizedFile,
  );
  const fileText = matchingChangedFile ? extractFileTextForContext(matchingChangedFile) : "";
  const nearbyText = extractNearbyContextWindow(fileText, finding.lineStart);

  const snippet = typeof finding.codeSnippet === "string" ? finding.codeSnippet : "";
  const description = typeof finding.description === "string" ? finding.description : "";
  const explanation = typeof finding.explanation === "string" ? finding.explanation : "";
  const ruleText = [
    typeof finding.ruleId === "string" ? finding.ruleId : "",
    typeof finding.type === "string" ? finding.type : "",
    ...(Array.isArray(finding.matchedSignatures) ? finding.matchedSignatures.map(String) : []),
    description,
    explanation,
  ].join(" ");
  const inspectionText = `${snippet}\n${nearbyText}`;

  const signals: RiskSignalContribution[] = [
    {
      id: "SEVERITY_BASE",
      label: `${severity} base`,
      delta: baseScore,
      reason: `Base score from original ${severity} severity`,
    },
  ];

  const isTestOrExample =
    persistedSignals.has("TEST_OR_EXAMPLE_PATH") ||
    (normalizedFile.length > 0 && TEST_OR_EXAMPLE_PATH_RE.test(normalizedFile));

  const explicitMissingAuthRule = MISSING_AUTH_RULE_RE.test(ruleText);
  const hasRouteExposure =
    !isTestOrExample &&
    (persistedSignals.has("PUBLIC_ROUTE_EXPOSURE") ||
      explicitMissingAuthRule ||
      ROUTE_PATH_RE.test(normalizedFile) ||
      ROUTE_DECLARATION_RE.test(inspectionText));

  const hasAuthMiddleware =
    !explicitMissingAuthRule &&
    (persistedSignals.has("AUTH_MIDDLEWARE_PRESENT") || AUTH_MIDDLEWARE_RE.test(inspectionText));

  if (hasRouteExposure) {
    signals.push({
      id: "PUBLIC_ROUTE_EXPOSURE",
      label: "public route",
      delta: RISK_SIGNAL_DELTAS.PUBLIC_ROUTE_EXPOSURE,
      reason: "Finding appears in a public or HTTP route handler path",
    });

    if (hasAuthMiddleware) {
      signals.push({
        id: "AUTH_MIDDLEWARE_PRESENT",
        label: "auth middleware",
        delta: RISK_SIGNAL_DELTAS.AUTH_MIDDLEWARE_PRESENT,
        reason: "Authentication middleware or session check detected near route",
      });
    } else {
      signals.push({
        id: "MISSING_AUTH_MIDDLEWARE",
        label: "no auth guard",
        delta: RISK_SIGNAL_DELTAS.MISSING_AUTH_MIDDLEWARE,
        reason: explicitMissingAuthRule
          ? "Rule flagged missing authentication on endpoint"
          : "Exposed route handler lacks recognizable authentication middleware",
      });
    }
  } else if (!isTestOrExample && explicitMissingAuthRule) {
    signals.push({
      id: "MISSING_AUTH_MIDDLEWARE",
      label: "no auth guard",
      delta: RISK_SIGNAL_DELTAS.MISSING_AUTH_MIDDLEWARE,
      reason: "Rule flagged missing authentication check",
    });
  }

  const changedDep = persistedSignals.has("CHANGED_CODE_DEPENDENCY")
    ? { matched: true, reason: "Imported by changed pull request code" }
    : detectChangedCodeDependency(finding, normalizedFile, context);

  if (changedDep.matched) {
    signals.push({
      id: "CHANGED_CODE_DEPENDENCY",
      label: "changed dependency",
      delta: RISK_SIGNAL_DELTAS.CHANGED_CODE_DEPENDENCY,
      reason: changedDep.reason ?? "Dependency of changed code",
    });
  }

  if (isTestOrExample) {
    signals.push({
      id: "TEST_OR_EXAMPLE_PATH",
      label: "test/example path",
      delta: RISK_SIGNAL_DELTAS.TEST_OR_EXAMPLE_PATH,
      reason: `Located in non-production test or example path (${normalizedFile})`,
    });
  }

  const rawTotal = signals.reduce((sum, s) => sum + s.delta, 0);
  const score = Math.max(0, Math.min(100, Math.round(rawTotal)));

  return {
    score,
    baseScore,
    severity,
    signals,
  };
}

/**
 * Resolves a finding's risk score and signal list: reuses persisted/attached
 * `riskScore` and `riskSignals` when valid, otherwise computes them deterministically.
 */
export function resolveFindingRiskAssessment(
  finding: RiskAssessableFinding,
  context?: RiskScoringContext,
): FindingRiskAssessment {
  const computed = computeFindingRiskAssessment(finding, context);
  if (
    typeof finding.riskScore === "number" &&
    Number.isFinite(finding.riskScore) &&
    Array.isArray(finding.riskSignals) &&
    finding.riskSignals.length > 0
  ) {
    return {
      score: Math.max(0, Math.min(100, Math.round(finding.riskScore))),
      baseScore: computed.baseScore,
      severity: computed.severity,
      signals: finding.riskSignals as RiskSignalContribution[],
    };
  }
  return computed;
}

export function formatRiskSignalDelta(delta: number): string {
  return delta >= 0 ? `+${delta}` : `${delta}`;
}

export function formatRiskSignalsSummary(
  signals: readonly RiskSignalContribution[] | undefined,
  includeBase = false,
): string {
  if (!Array.isArray(signals) || signals.length === 0) return "";
  const filtered = includeBase ? signals : signals.filter((s) => s.id !== "SEVERITY_BASE");
  if (filtered.length === 0) {
    const base = signals.find((s) => s.id === "SEVERITY_BASE");
    return base ? `${base.label} (${formatRiskSignalDelta(base.delta)})` : "";
  }
  return filtered.map((s) => `${formatRiskSignalDelta(s.delta)} ${s.label}`).join(", ");
}

function compareStringsDeterministic(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/**
 * Total deterministic comparator ordering findings highest risk first while
 * keeping equal-score order completely stable across runs and locales.
 */
export function compareFindingsByRisk(a: RiskAssessableFinding, b: RiskAssessableFinding): number {
  const scoreA =
    typeof a.riskScore === "number" && Number.isFinite(a.riskScore)
      ? a.riskScore
      : computeFindingRiskAssessment(a).score;
  const scoreB =
    typeof b.riskScore === "number" && Number.isFinite(b.riskScore)
      ? b.riskScore
      : computeFindingRiskAssessment(b).score;
  if (scoreA !== scoreB) {
    return scoreB - scoreA;
  }

  const sevRankDiff =
    severityRank(parseSeverity(a.severity)) - severityRank(parseSeverity(b.severity));
  if (sevRankDiff !== 0) {
    return sevRankDiff;
  }

  const shadowDiff = Number(isShadowFinding(a)) - Number(isShadowFinding(b));
  if (shadowDiff !== 0) {
    return shadowDiff;
  }

  const fileDiff = compareStringsDeterministic(
    normalizePathSlashes(a.fileLocation),
    normalizePathSlashes(b.fileLocation),
  );
  if (fileDiff !== 0) {
    return fileDiff;
  }

  const lineA =
    typeof a.lineStart === "number" && Number.isFinite(a.lineStart)
      ? a.lineStart
      : Number.MAX_SAFE_INTEGER;
  const lineB =
    typeof b.lineStart === "number" && Number.isFinite(b.lineStart)
      ? b.lineStart
      : Number.MAX_SAFE_INTEGER;
  if (lineA !== lineB) {
    return lineA - lineB;
  }

  const typeDiff = compareStringsDeterministic(
    typeof a.type === "string" ? a.type : "",
    typeof b.type === "string" ? b.type : "",
  );
  if (typeDiff !== 0) {
    return typeDiff;
  }

  return compareStringsDeterministic(
    typeof a.fingerprint === "string" ? a.fingerprint : "",
    typeof b.fingerprint === "string" ? b.fingerprint : "",
  );
}

/** Returns a new deterministically risk-ordered array without mutating inputs. */
export function sortFindingsByRisk<T extends RiskAssessableFinding>(findings: readonly T[]): T[] {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort((a, b) => compareFindingsByRisk(a.finding, b.finding) || a.index - b.index)
    .map((entry) => entry.finding);
}

/** Attaches `riskScore` + `riskSignals` to each finding and returns them ordered by risk. */
export function scoreAndOrderFindings<T extends RiskAssessableFinding>(
  findings: readonly T[],
  context?: RiskScoringContext,
): Array<T & { riskScore: number; riskSignals: RiskSignalContribution[] }> {
  const scored = findings.map((finding) => {
    const assessment = computeFindingRiskAssessment(finding, context);
    return {
      ...finding,
      riskScore: assessment.score,
      riskSignals: assessment.signals,
    };
  });
  return sortFindingsByRisk(scored);
}
