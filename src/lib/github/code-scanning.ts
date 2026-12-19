import { gzipSync } from "node:zlib";
import { normalizeFindingType, type FindingCategory } from "@/lib/finding-taxonomy";
import { storedSeverityRank, toStoredSeverity, type StoredSeverity } from "@/lib/severity";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { resolveCwe } from "@/lib/cwe";
import {
  GITHUB_SARIF_MAX_GZIP_BYTES,
  GITHUB_SARIF_MAX_JSON_BYTES,
  validateSarifAgainstOfficialSchema,
  type SarifSchemaValidationOptions,
} from "./sarif-schema";

/**
 * Publishing scan results to GitHub's native Code Scanning UI.
 *
 * `packages/cli/src/sarif.ts` also produces SARIF, but from the CLI scanner's own
 * `FileScanResult[]` and only for its console-secret-logging rules. Server
 * findings are a different shape entirely (type, severity, fileLocation,
 * fingerprint, AI-written explanation), so the two builders stay separate
 * rather than one growing a union of both worlds.
 *
 * The upload endpoint is documented at
 * https://docs.github.com/en/rest/code-scanning/code-scanning#upload-an-analysis-as-sarif-data
 * and requires the installation to hold `security_events: write` — shown in the
 * GitHub App settings UI as "Code scanning alerts: Read & Write".
 */

/** SARIF severity levels GitHub recognises. */
export type SarifLevel = "error" | "warning" | "note";

/** The subset of a server finding this module needs. */
export interface CodeScanningFinding {
  type?: unknown;
  severity?: unknown;
  fileLocation?: string | null;
  lineStart?: number | null;
  lineEnd?: number | null;
  codeSnippet?: string | null;
  policyName?: string | null;
  description?: string | null;
  explanation?: string | null;
  remediation?: string | null;
  fingerprint?: string | null;
  cwe?: string | null;
}

export const SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json";

export interface SarifDocument {
  $schema: string;
  version: "2.1.0";
  runs: SarifRun[];
}

interface SarifInvocationNotification {
  descriptor?: { id: string };
  level: SarifLevel;
  message: { text: string };
}

interface SarifInvocation {
  executionSuccessful: boolean;
  toolExecutionNotifications?: SarifInvocationNotification[];
}

interface SarifRun {
  tool: { driver: SarifDriver };
  automationDetails?: { id: string };
  invocations?: SarifInvocation[];
  results: SarifResult[];
  properties?: Record<string, unknown>;
}

interface SarifDriver {
  name: string;
  version: string;
  informationUri: string;
  rules: SarifRule[];
}

interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string; markdown?: string };
  defaultConfiguration: { level: SarifLevel };
  properties: { tags: string[]; "security-severity": string };
  helpUri: string;
}

interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region?: { startLine: number; endLine?: number; snippet?: { text: string } };
    };
  }>;
  partialFingerprints?: Record<string, string>;
  properties?: { policy?: string; [key: string]: unknown };
}

const TOOL_NAME = "SecureFlow";

/**
 * Reported to GitHub as the analysing tool's version, and shown on the alert.
 * Kept in step with `package.json` by hand — it is a label, not a dependency,
 * and importing the manifest into a worker bundle to read one string is a
 * poor trade.
 */
const TOOL_VERSION = "0.1.0";
const INFORMATION_URI = "https://github.com/GauravKarakoti/SecureFlow";

/**
 * Key under which our own fingerprint travels.
 *
 * GitHub uses `partialFingerprints` to recognise an alert it has already seen.
 * Without one it falls back to the surrounding snippet, so a finding that
 * merely shifted down a few lines reopens as a brand new alert and any triage
 * a developer did on it is lost. `computeFingerprint` already gives us a
 * stable identity across commits, which is exactly what this field wants.
 */
export const FINGERPRINT_KEY = "secureflow/finding/v1";

/**
 * GitHub keeps the top 5,000 results by severity and the endpoint rejects
 * anything past 25,000, so the cap is applied here — severity-ordered — rather
 * than letting the server decide which findings survive.
 */
export const MAX_RESULTS = 5000;
export const MAX_SARIF_JSON_BYTES = GITHUB_SARIF_MAX_JSON_BYTES;
export const MAX_SARIF_GZIP_BYTES = GITHUB_SARIF_MAX_GZIP_BYTES;

export interface SarifBuildOptions {
  /** Override max results per run (defaults to MAX_RESULTS = 5000). */
  maxResults?: number;
  /** Override uncompressed SARIF JSON size limit in bytes (defaults to 50 MiB). */
  maxJsonBytes?: number;
  /** Override gzipped SARIF size limit in bytes (defaults to 10 MiB). */
  maxGzipBytes?: number;
}

/** Severity as GitHub's alert list understands it, via the `security-severity` property. */
const SECURITY_SEVERITY: Readonly<Record<StoredSeverity, string>> = {
  CRITICAL: "9.5",
  HIGH: "8.0",
  MEDIUM: "5.5",
  LOW: "3.0",
  INFO: "1.0",
};

const LEVEL: Readonly<Record<StoredSeverity, SarifLevel>> = {
  CRITICAL: "error",
  HIGH: "error",
  MEDIUM: "warning",
  LOW: "note",
  INFO: "note",
};

const CATEGORY_DESCRIPTION: Readonly<Record<FindingCategory, string>> = {
  SECRET: "A credential, token or key appears in the source rather than in configuration.",
  VULNERABILITY: "Code that an attacker can use to change behaviour or reach data.",
  MISCONFIG: "A setting that weakens the security posture of the service or its dependencies.",
  OTHER: "A security-relevant finding outside the named categories.",
};

const CATEGORY_HELP: Readonly<Record<FindingCategory, string>> = {
  SECRET:
    "Remove hardcoded secrets, revoke exposed credentials immediately, and load secrets from a managed vault or environment variables.",
  VULNERABILITY:
    "Validate and sanitize untrusted inputs, enforce parameterized/safe APIs, and follow defense-in-depth controls.",
  MISCONFIG:
    "Harden security settings to follow least privilege, disable insecure defaults, and enforce explicit allowlists.",
  OTHER:
    "Inspect the flagged location and apply remediation guidance to ensure secure coding compliance.",
};

const DEFAULT_CATEGORY_CWE: Readonly<Record<FindingCategory, string>> = {
  SECRET: "CWE-798",
  VULNERABILITY: "CWE-20",
  MISCONFIG: "CWE-16",
  OTHER: "CWE-693",
};

/**
 * Repository-relative POSIX path, which is the only thing GitHub can match
 * against the commit's tree. A Windows runner produces backslashes and some
 * scanners prefix `./`; both make GitHub drop the location silently.
 */
function normalizeUri(fileLocation: string | null | undefined): string {
  if (!fileLocation) return "unknown";

  const cleaned = fileLocation
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/|\/)+/, "")
    .replace(/\/+/g, "/")
    .trim();
  return cleaned.length > 0 ? cleaned : "unknown";
}

/** A positive integer line, or null when the scanner could not place the finding. */
function normalizeLine(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;

  const line = Math.floor(value);
  return line >= 1 ? line : null;
}

function ruleIdFor(category: FindingCategory, severity: StoredSeverity): string {
  return `secureflow/${category.toLowerCase()}/${severity.toLowerCase()}`;
}

/** First non-empty text, so the alert says something useful even without AI enrichment. */
function messageFor(finding: CodeScanningFinding, category: FindingCategory): string {
  const candidates = [finding.explanation, finding.description, finding.remediation];

  for (const candidate of candidates) {
    if (typeof candidate === "string" && candidate.trim().length > 0) {
      return maskFindingText(candidate.trim());
    }
  }

  return `SecureFlow flagged a ${category.toLowerCase()} finding here.`;
}

function resolveNormalizedRuleCwe(finding: CodeScanningFinding, category: FindingCategory): string {
  if (typeof finding.cwe === "string" && finding.cwe.trim()) {
    const match = finding.cwe.toUpperCase().match(/(?:CWE-)?(\d+)/);
    if (match) return `CWE-${match[1]}`;
  }
  const resolved = resolveCwe({
    cwe: typeof finding.cwe === "string" ? finding.cwe : undefined,
    type: typeof finding.type === "string" ? finding.type : undefined,
    explanation: finding.explanation ?? undefined,
    description: finding.description ?? undefined,
    fileLocation: finding.fileLocation ?? undefined,
  });
  return resolved ? resolved.toUpperCase() : DEFAULT_CATEGORY_CWE[category];
}

function assembleSarifDocument(
  selected: readonly CodeScanningFinding[],
  truncationInfo?: {
    totalFindingsCount: number;
    reason: string;
  },
): SarifDocument {
  const rules: SarifRule[] = [];
  const ruleIndexById = new Map<string, number>();
  const results: SarifResult[] = [];

  for (const finding of selected) {
    const category = normalizeFindingType(finding.type);
    const severity = toStoredSeverity(finding.severity);
    const id = ruleIdFor(category, severity);
    const resolvedCwe = resolveNormalizedRuleCwe(finding, category);

    let ruleIndex = ruleIndexById.get(id);
    if (ruleIndex === undefined) {
      ruleIndex = rules.length;
      ruleIndexById.set(id, ruleIndex);
      const tags = ["security", `secureflow:${category.toLowerCase()}`, resolvedCwe];
      rules.push({
        id,
        name: `${category}${severity}`,
        shortDescription: { text: `${severity} ${category.toLowerCase()} finding` },
        fullDescription: { text: CATEGORY_DESCRIPTION[category] },
        help: {
          text: `${CATEGORY_DESCRIPTION[category]} ${CATEGORY_HELP[category]}`,
          markdown: `${CATEGORY_DESCRIPTION[category]}\n\n**Remediation:** ${CATEGORY_HELP[category]}`,
        },
        defaultConfiguration: { level: LEVEL[severity] },
        properties: {
          tags,
          "security-severity": SECURITY_SEVERITY[severity],
        },
        helpUri: INFORMATION_URI,
      });
    } else if (!rules[ruleIndex].properties.tags.includes(resolvedCwe)) {
      rules[ruleIndex].properties.tags.push(resolvedCwe);
    }

    const startLine = normalizeLine(finding.lineStart);
    const endLine = normalizeLine(finding.lineEnd);
    const maskedSnippet =
      typeof finding.codeSnippet === "string" && finding.codeSnippet.trim().length > 0
        ? maskFindingText(finding.codeSnippet.trim())
        : null;
    const policyName =
      typeof finding.policyName === "string" && finding.policyName.trim().length > 0
        ? finding.policyName.trim()
        : null;

    results.push({
      ruleId: id,
      ruleIndex,
      level: LEVEL[severity],
      message: { text: messageFor(finding, category) },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: normalizeUri(finding.fileLocation) },
            // Omitted rather than faked when the scanner could not place the
            // finding: GitHub rejects a region with no valid startLine, and
            // pointing every unplaced finding at line 1 would be a lie.
            ...(startLine !== null
              ? {
                  region: {
                    startLine,
                    ...(endLine !== null && endLine >= startLine ? { endLine } : {}),
                    ...(maskedSnippet ? { snippet: { text: maskedSnippet } } : {}),
                  },
                }
              : {}),
          },
        },
      ],
      ...(finding.fingerprint
        ? { partialFingerprints: { [FINGERPRINT_KEY]: finding.fingerprint } }
        : {}),
      ...(policyName ? { properties: { policy: policyName } } : {}),
    });
  }

  const truncated =
    truncationInfo !== undefined && selected.length < truncationInfo.totalFindingsCount;
  const omittedCount = truncated ? truncationInfo.totalFindingsCount - selected.length : 0;
  const truncationNote = truncated
    ? `SecureFlow truncated ${omittedCount} lower-severity finding(s) (kept top ${selected.length} of ${truncationInfo.totalFindingsCount} highest-severity results; ${truncationInfo.reason}).`
    : undefined;

  return {
    $schema: SARIF_SCHEMA_URL,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
            informationUri: INFORMATION_URI,
            rules,
          },
        },
        // Keeps this analysis distinct from any other tool's results on the
        // same commit, so uploads do not overwrite each other.
        automationDetails: { id: "secureflow/pull-request-scan" },
        ...(truncationNote
          ? {
              invocations: [
                {
                  executionSuccessful: true,
                  toolExecutionNotifications: [
                    {
                      descriptor: { id: "secureflow/results-truncated" },
                      level: "note",
                      message: { text: truncationNote },
                    },
                  ],
                },
              ],
              properties: {
                truncated: true,
                totalFindingsCount: truncationInfo!.totalFindingsCount,
                keptFindingsCount: selected.length,
                omittedFindingsCount: omittedCount,
                truncationReason: truncationInfo!.reason,
                truncationNote,
              },
            }
          : {}),
        results,
      },
    ],
  };
}

function fitsSarifByteLimits(
  doc: SarifDocument,
  maxJsonBytes: number,
  maxGzipBytes: number,
  checkGzip: boolean,
): boolean {
  const json = JSON.stringify(doc);
  const jsonBytes = Buffer.byteLength(json, "utf8");
  if (jsonBytes > maxJsonBytes) return false;
  if (!checkGzip && jsonBytes <= maxGzipBytes) return true;
  return gzipSync(Buffer.from(json, "utf8")).length <= maxGzipBytes;
}

/**
 * Map server findings onto a SARIF 2.1.0 document.
 *
 * Enforces GitHub Code Scanning limits (5,000 results per run and byte/gzip caps),
 * preserving the highest-severity findings first and attaching a documented truncation
 * note in `run.invocations` and `run.properties` when findings are omitted (#2924).
 */
export function buildSarifDocument(
  findings: readonly CodeScanningFinding[],
  options: SarifBuildOptions = {},
): SarifDocument {
  const effectiveMaxResults =
    typeof options.maxResults === "number" &&
    Number.isFinite(options.maxResults) &&
    options.maxResults >= 0
      ? Math.floor(options.maxResults)
      : MAX_RESULTS;
  const effectiveMaxJsonBytes =
    typeof options.maxJsonBytes === "number" &&
    Number.isFinite(options.maxJsonBytes) &&
    options.maxJsonBytes > 0
      ? Math.floor(options.maxJsonBytes)
      : MAX_SARIF_JSON_BYTES;
  const effectiveMaxGzipBytes =
    typeof options.maxGzipBytes === "number" &&
    Number.isFinite(options.maxGzipBytes) &&
    options.maxGzipBytes > 0
      ? Math.floor(options.maxGzipBytes)
      : MAX_SARIF_GZIP_BYTES;
  const checkGzipExplicit = options.maxGzipBytes !== undefined;

  // Most severe first, so truncation drops the least important findings
  // rather than whichever happened to be scanned last.
  const ordered = [...findings].sort(
    (a, b) =>
      storedSeverityRank(toStoredSeverity(a.severity)) -
      storedSeverityRank(toStoredSeverity(b.severity)),
  );

  const countCapped = ordered.length > effectiveMaxResults;
  const initialCount = Math.min(ordered.length, effectiveMaxResults);
  const initialDoc = assembleSarifDocument(
    ordered.slice(0, initialCount),
    countCapped
      ? {
          totalFindingsCount: ordered.length,
          reason: `result count ceiling (${effectiveMaxResults}) exceeded`,
        }
      : undefined,
  );

  if (
    fitsSarifByteLimits(initialDoc, effectiveMaxJsonBytes, effectiveMaxGzipBytes, checkGzipExplicit)
  ) {
    return initialDoc;
  }

  // Binary-search the largest prefix `k` of highest-severity findings fitting within byte/gzip limits.
  let lo = 0;
  let hi = initialCount;
  let bestDoc = assembleSarifDocument([], {
    totalFindingsCount: ordered.length,
    reason: "SARIF payload byte size limit exceeded",
  });

  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const reason =
      countCapped && mid === effectiveMaxResults
        ? `result count ceiling (${effectiveMaxResults}) exceeded`
        : "SARIF payload byte size limit exceeded";
    const candidate = assembleSarifDocument(ordered.slice(0, mid), {
      totalFindingsCount: ordered.length,
      reason,
    });
    if (
      fitsSarifByteLimits(
        candidate,
        effectiveMaxJsonBytes,
        effectiveMaxGzipBytes,
        checkGzipExplicit,
      )
    ) {
      bestDoc = candidate;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }

  return bestDoc;
}

/**
 * Validates that a serialized payload satisfies the OASIS SARIF 2.1.0 schema and
 * GitHub Code Scanning limits, rule metadata, and location invariants (#2353, #2924).
 */
export function validateSarifDocumentSchema(
  doc: unknown,
  options?: SarifSchemaValidationOptions,
): { valid: boolean; errors: string[] } {
  const { valid, errors } = validateSarifAgainstOfficialSchema(doc, options);
  return { valid, errors };
}

/** gzip, then Base64 — the encoding the endpoint requires. */
export function encodeSarif(document: SarifDocument): string {
  return gzipSync(Buffer.from(JSON.stringify(document), "utf8")).toString("base64");
}

/** 40 hex characters (SHA-1) or 64 (SHA-256), per the endpoint's own pattern. */
export function isValidCommitSha(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$/.test(value);
}

/** `refs/pull/<number>/head` for a pull request scan. */
export function pullRequestRef(pullNumber: number): string {
  return `refs/pull/${pullNumber}/head`;
}

export type SarifUploadOutcome =
  | { status: "uploaded"; id: string | null; url: string | null }
  | { status: "skipped"; reason: SarifSkipReason; statusCode?: number };

export type SarifSkipReason =
  /** Advanced Security is off, the repo is archived, or the App lacks `security_events: write`. */
  | "code-scanning-unavailable"
  /** Too large even after gzip. */
  | "payload-too-large"
  /** GitHub rejected the document, or the call failed for any other reason. */
  | "upload-failed"
  /** Nothing to associate the analysis with. */
  | "invalid-commit-sha";

/** Minimal shape of the installation Octokit this module needs. */
export interface CodeScanningClient {
  request: (route: string, params: Record<string, unknown>) => Promise<{ data?: unknown }>;
}

export interface UploadSarifParams {
  owner: string;
  repo: string;
  commitSha: string;
  ref: string;
  document: SarifDocument;
  /** Repository root on the machine that produced the scan, when it is known. */
  checkoutUri?: string;
}

/**
 * Upload one analysis, and never let the result of that decide whether a scan
 * succeeded.
 *
 * A 403 here is the normal answer for a private repository without Advanced
 * Security, and a 404 is what an installation without the permission sees.
 * Neither says anything about the code that was scanned, so both come back as
 * `skipped` for the caller to log rather than as a thrown error that would fail
 * a pull request check.
 */
export async function uploadSarifAnalysis(
  client: CodeScanningClient,
  params: UploadSarifParams,
): Promise<SarifUploadOutcome> {
  if (!isValidCommitSha(params.commitSha)) {
    return { status: "skipped", reason: "invalid-commit-sha" };
  }

  try {
    const response = await client.request("POST /repos/{owner}/{repo}/code-scanning/sarifs", {
      owner: params.owner,
      repo: params.repo,
      commit_sha: params.commitSha,
      ref: params.ref,
      sarif: encodeSarif(params.document),
      ...(params.checkoutUri ? { checkout_uri: params.checkoutUri } : {}),
    });

    const data = (response?.data ?? {}) as { id?: unknown; url?: unknown };

    return {
      status: "uploaded",
      id: typeof data.id === "string" ? data.id : null,
      url: typeof data.url === "string" ? data.url : null,
    };
  } catch (error) {
    const statusCode = (error as { status?: number })?.status;

    if (statusCode === 403 || statusCode === 404) {
      return { status: "skipped", reason: "code-scanning-unavailable", statusCode };
    }

    if (statusCode === 413) {
      return { status: "skipped", reason: "payload-too-large", statusCode };
    }

    return { status: "skipped", reason: "upload-failed", ...(statusCode ? { statusCode } : {}) };
  }
}
