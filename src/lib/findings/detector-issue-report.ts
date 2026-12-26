import { auditSecretMasking, maskSecrets, REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import { resolveFindingRuleIdentity } from "@/lib/analytics/rule-dismissal";
import { detectFileLanguage } from "@/lib/scanner/language-detector";

export const SECUREFLOW_UPSTREAM_NEW_ISSUE_URL =
  "https://github.com/GauravKarakoti/SecureFlow/issues/new";

export const MAX_PREFILLED_URL_LENGTH = 7200;

export interface DetectorIssueReportInput {
  type: string;
  severity?: string | null;
  cwe?: string | null;
  tag?: string | null;
  complianceTags?: readonly string[] | null;
  suppressionRuleId?: string | null;
  fileLocation?: string | null;
  lineStart?: number | null;
  lineEnd?: number | null;
  codeSnippet?: string | null;
  explanation?: string | null;
  isPrivateRepo?: boolean;
  language?: string | null;
  framework?: string | null;
}

export interface DetectorIssueReportDraft {
  title: string;
  body: string;
  ruleId: string;
  source: "deterministic" | "ai";
  language: string;
  framework?: string;
  fileType: string;
  maskedContext: string;
  isPrivateRepo: boolean;
}

const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const LOCAL_HOME_PATH_PATTERN =
  /(?:\/(?:Users|home)\/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)(?:[/\\][^\s"'`)]*)*/g;

/**
 * Strips credentials, secret patterns, high-entropy blobs, emails, and user home
 * paths so no raw secret values or private local paths can enter a detector report.
 */
export function anonymizeDetectorContext(text: string | null | undefined, maxLength = 800): string {
  if (!text || typeof text !== "string") return "";

  const masked = maskSecrets(text);
  const scrubbed = scrubCredentials(masked)
    .replace(EMAIL_PATTERN, "[REDACTED_EMAIL]")
    .replace(LOCAL_HOME_PATH_PATTERN, "[REDACTED_PATH]")
    .trim();

  if (scrubbed.length <= maxLength) {
    return scrubbed;
  }

  return `${scrubbed.slice(0, Math.max(0, maxLength - 18)).trimEnd()}\n... [truncated]`;
}

/**
 * Reduces a repository file path down to only its file extension or generic manifest
 * name so internal repository folder structures and filenames are not leaked.
 */
export function anonymizeFileType(fileLocation: string | null | undefined): string {
  if (!fileLocation || typeof fileLocation !== "string") return "unknown";
  const base = fileLocation.trim().split(/[/\\]/).pop() ?? "";
  if (!base) return "unknown";

  const lowerBase = base.toLowerCase();
  if (lowerBase.startsWith(".env")) {
    return ".env";
  }
  if (lowerBase === "dockerfile" || lowerBase === "jenkinsfile" || lowerBase === "makefile") {
    return lowerBase;
  }

  const dotIdx = base.lastIndexOf(".");
  if (dotIdx > 0 && dotIdx < base.length - 1) {
    return base.slice(dotIdx).toLowerCase();
  }

  return "extensionless";
}

/**
 * Builds an anonymized, user-editable detector bug / false-positive report draft.
 */
export function buildDetectorIssueReport(
  input: DetectorIssueReportInput,
): DetectorIssueReportDraft {
  const { ruleId, source } = resolveFindingRuleIdentity({
    type: input.type || "SECURITY_FINDING",
    cwe: input.cwe,
    tag: input.tag,
    complianceTags: input.complianceTags,
    suppressionRuleId: input.suppressionRuleId,
  });

  const rawContext = input.codeSnippet ?? "";
  const detected = detectFileLanguage(input.fileLocation ?? "", rawContext);
  const language =
    typeof input.language === "string" && input.language.trim()
      ? input.language.trim().toLowerCase()
      : detected.language;
  const framework =
    typeof input.framework === "string" && input.framework.trim()
      ? input.framework.trim().toLowerCase()
      : detected.framework;

  const fileType = anonymizeFileType(input.fileLocation);
  const maskedContext = anonymizeDetectorContext(input.codeSnippet, 700);
  const maskedReason = anonymizeDetectorContext(input.explanation, 300);

  const langDisplay = framework ? `${language} (${framework})` : language;
  const severity = (input.severity || "UNKNOWN").trim().toUpperCase();
  const cweDisplay = input.cwe?.trim() || "None";

  const rawTitle = `[Detector Issue] ${ruleId} in ${langDisplay}`;
  const title = rawTitle.length > 120 ? `${rawTitle.slice(0, 117)}...` : rawTitle;

  const contextFenceLang =
    /^[a-z0-9_-]+$/i.test(language) && language !== "unknown" ? language : "";

  const bodyLines = [
    "### Detector Issue Summary",
    "",
    `- **Rule ID:** \`${ruleId}\``,
    `- **Detector Source:** ${source}`,
    `- **Finding Type:** ${input.type || "UNKNOWN"}`,
    `- **Severity:** ${severity}`,
    `- **CWE:** ${cweDisplay}`,
    `- **Language:** ${langDisplay}`,
    `- **File Type:** \`${fileType}\``,
    "",
    "### Issue Category",
    "- [ ] False positive (safe code flagged)",
    "- [ ] Wrong severity or explanation",
    "- [ ] Missed context / framework pattern",
    "",
    "### Masked Context",
    `\`\`\`${contextFenceLang}`,
    maskedContext || "(No code context attached)",
    "```",
  ];

  if (maskedReason) {
    bodyLines.push("", "### Detector Explanation (Masked)", maskedReason);
  }

  bodyLines.push(
    "",
    "### Expected Behavior",
    "<!-- Describe why this detector result was inaccurate before submitting. -->",
    "",
  );

  return {
    title,
    body: bodyLines.join("\n"),
    ruleId,
    source,
    language,
    ...(framework ? { framework } : {}),
    fileType,
    maskedContext,
    isPrivateRepo: Boolean(input.isPrivateRepo),
  };
}

/**
 * Checks whether a user-edited draft may contain an unmasked secret value.
 */
export function detectPotentialSecretInDraft(text: string): boolean {
  if (!text) return false;
  const audit = auditSecretMasking(text.replaceAll(REDACTION_PLACEHOLDER, ""));
  if (audit.appliedRuleIds.length > 0 || audit.entropyRedactedTokenCount > 0) {
    return true;
  }
  return scrubCredentials(text) !== text;
}

/**
 * Constructs a prefilled GitHub new-issue URL without sending any request on its own.
 */
export function buildPrefilledGitHubIssueUrl(params: {
  title: string;
  body: string;
  baseUrl?: string;
  labels?: string[];
}): string {
  const baseUrl = params.baseUrl || SECUREFLOW_UPSTREAM_NEW_ISSUE_URL;
  const labels = params.labels ?? ["detector-feedback"];

  const buildUrl = (titleVal: string, bodyVal: string) => {
    const url = new URL(baseUrl);
    if (labels.length > 0) {
      url.searchParams.set("labels", labels.join(","));
    }
    url.searchParams.set("title", titleVal);
    url.searchParams.set("body", bodyVal);
    return url.toString();
  };

  let bodyVal = params.body;
  let fullUrl = buildUrl(params.title, bodyVal);

  // Guard against HTTP 414 URI Too Long by trimming the body when needed.
  if (fullUrl.length > MAX_PREFILLED_URL_LENGTH && bodyVal.length > 120) {
    const suffix = "\n\n... [truncated for URL length]";
    let low = 0;
    let high = bodyVal.length;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      const candidate = buildUrl(params.title, `${bodyVal.slice(0, mid)}${suffix}`);
      if (candidate.length <= MAX_PREFILLED_URL_LENGTH) {
        low = mid;
      } else {
        high = mid - 1;
      }
    }
    bodyVal = `${bodyVal.slice(0, low)}${suffix}`;
    fullUrl = buildUrl(params.title, bodyVal);
  }

  return fullUrl;
}
