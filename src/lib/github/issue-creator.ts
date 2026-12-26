/**
 * GitHub App issue creation and finding template formatting.
 *
 * Implements Issue #1987:
 * - Pre-fills title and body with severity, policy, file and line link, explanation, and remediation advice.
 * - Redacts secrets and raw code snippets using existing masking (maskSecrets).
 * - Creates issues via GitHub App (requiring issues: write).
 * - Surfaces clear, actionable error messages when the permission is missing.
 */

import { maskSecrets } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import { resolveFindingRuleIdentity } from "@/lib/analytics/rule-dismissal";
import { createGitHubAppClient, getGitHubWebUrl } from "@/lib/github/app-auth";

export const DEFAULT_ISSUE_LABELS: readonly string[] = ["security", "secureflow"] as const;
export const MAX_ISSUE_SNIPPET_CHARS = 1_200;

export interface FindingIssueSourceData {
  id: string;
  type: string;
  severity: string;
  fileLocation: string;
  lineStart?: number | null;
  lineEnd?: number | null;
  codeSnippet?: string | null;
  explanation?: string | null;
  remediation?: string | null;
  policyDecision?: string | null;
  ruleId?: string | null;
  cwe?: string | null;
  tag?: string | null;
  complianceTags?: readonly string[] | null;
  suppressionRuleId?: string | null;
  repositoryFullName: string;
  pullRequestNumber?: number | null;
  commitSha?: string | null;
  secureFlowAppUrl?: string | null;
  labels?: readonly string[] | null;
}

export interface FormattedIssueTemplate {
  title: string;
  body: string;
  labels: string[];
  rule: string;
  findingUrl: string;
}

export class GitHubPermissionError extends Error {
  public statusCode: number = 403;
  constructor(message: string) {
    super(message);
    this.name = "GitHubPermissionError";
    Object.setPrototypeOf(this, GitHubPermissionError.prototype);
  }
}

function maskIssueText(text: string): string {
  return scrubCredentials(maskSecrets(text));
}

export function resolveSecureFlowAppUrl(
  explicitUrl?: string | null,
  env: NodeJS.ProcessEnv | Record<string, string | undefined> = process.env,
): string {
  const candidate =
    explicitUrl?.trim() ||
    env.NEXT_PUBLIC_APP_URL?.trim() ||
    env.AUTH_URL?.trim() ||
    "http://localhost:9002";
  return candidate.replace(/\/+$/, "");
}

export function resolveFindingIssueRule(
  finding: Pick<
    FindingIssueSourceData,
    "type" | "ruleId" | "cwe" | "tag" | "complianceTags" | "suppressionRuleId"
  >,
): string {
  const explicit = finding.ruleId?.trim();
  if (explicit) return explicit;
  const resolved = resolveFindingRuleIdentity({
    type: finding.type,
    cwe: finding.cwe,
    tag: finding.tag,
    complianceTags: finding.complianceTags,
    suppressionRuleId: finding.suppressionRuleId,
  });
  return resolved.ruleId || finding.type;
}

export function maskIssueSnippet(
  snippet?: string | null,
  maxLength: number = MAX_ISSUE_SNIPPET_CHARS,
): string | null {
  if (!snippet || typeof snippet !== "string" || !snippet.trim()) {
    return null;
  }
  const masked = maskIssueText(snippet).trim();
  if (!masked) return null;
  if (masked.length <= maxLength) {
    return masked;
  }
  return `${masked.slice(0, Math.max(0, maxLength - 18)).trimEnd()}\n... [truncated]`;
}

export function normalizeIssueLabels(
  labels?: readonly string[] | null,
  fallback: readonly string[] = DEFAULT_ISSUE_LABELS,
): string[] {
  const source = labels && labels.length > 0 ? labels : fallback;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of source) {
    const clean = maskIssueText(String(raw || "")).trim();
    if (!clean) continue;
    const key = clean.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(clean.slice(0, 50));
    if (out.length >= 10) break;
  }
  return out;
}

/**
 * Builds the pre-filled title, body, and labels for a finding issue.
 * Includes rule, severity, file link, remediation, SecureFlow finding URL,
 * and a masked code snippet with secrets redacted via `maskSecrets` + `scrubCredentials`.
 */
export function buildFindingIssueTemplate(
  finding: FindingIssueSourceData,
  env: NodeJS.ProcessEnv | Record<string, string | undefined> = process.env,
): FormattedIssueTemplate {
  const lineRange =
    finding.lineStart && finding.lineEnd && finding.lineStart !== finding.lineEnd
      ? `L${finding.lineStart}-L${finding.lineEnd}`
      : finding.lineStart
        ? `L${finding.lineStart}`
        : null;

  const safeRule = maskIssueText(resolveFindingIssueRule(finding));
  const rawTitle = `[Security] ${finding.severity}: ${finding.type} in ${finding.fileLocation}${lineRange ? ` (${lineRange})` : ""}`;
  const title = maskIssueText(rawTitle);

  const webUrl = getGitHubWebUrl(env);
  const repoUrl = `${webUrl}/${finding.repositoryFullName}`;
  const ref = finding.commitSha || "main";
  const fileLink = lineRange
    ? `[${finding.fileLocation}#${lineRange}](${repoUrl}/blob/${ref}/${finding.fileLocation}#${lineRange})`
    : `[${finding.fileLocation}](${repoUrl}/blob/${ref}/${finding.fileLocation})`;

  const prLink = finding.pullRequestNumber
    ? `[#${finding.pullRequestNumber}](${repoUrl}/pull/${finding.pullRequestNumber})`
    : "N/A";

  const appUrl = resolveSecureFlowAppUrl(finding.secureFlowAppUrl, env);
  const findingUrl = `${appUrl}/dashboard/findings/${encodeURIComponent(finding.id)}`;

  const safeExplanation = finding.explanation
    ? maskIssueText(finding.explanation)
    : "No explanation provided.";

  const safeRemediation = finding.remediation
    ? maskIssueText(finding.remediation)
    : "Follow standard security practices to resolve this.";

  const maskedSnippet = maskIssueSnippet(finding.codeSnippet);
  const defaultSeverityLabel = finding.severity
    ? `severity:${finding.severity.trim().toLowerCase()}`
    : null;
  const labels = normalizeIssueLabels(
    finding.labels,
    defaultSeverityLabel ? [...DEFAULT_ISSUE_LABELS, defaultSeverityLabel] : DEFAULT_ISSUE_LABELS,
  );

  const bodyParts = [
    `## Security Finding Details`,
    ``,
    `- **Rule:** \`${safeRule}\``,
    `- **Severity:** ${finding.severity}`,
    `- **Policy Decision:** ${finding.policyDecision || "N/A"}`,
    `- **Finding Type:** ${finding.type}`,
    `- **Location:** ${fileLink}`,
    `- **Pull Request:** ${prLink}`,
    `- **SecureFlow Finding:** [View in SecureFlow](${findingUrl})`,
    ``,
    `### Explanation`,
    safeExplanation,
    ...(maskedSnippet
      ? [``, `### Snippet (Masked)`, "```", maskedSnippet.replace(/```/g, "`\u200b``"), "```"]
      : []),
    ``,
    `### Remediation Guidance`,
    safeRemediation,
    ``,
    `---`,
    `*Created automatically by SecureFlow. Secret values inside snippets and descriptions have been masked.*`,
  ];

  return {
    title,
    body: maskIssueText(bodyParts.join("\n")),
    labels,
    rule: safeRule,
    findingUrl,
  };
}

export interface OctokitIssuesClient {
  rest: {
    issues: {
      create: (params: {
        owner: string;
        repo: string;
        title: string;
        body: string;
        labels?: string[];
      }) => Promise<{ data: { html_url: string; number: number } }>;
    };
  };
}

export interface GitHubAppClientLike {
  octokit: {
    rest: {
      apps: {
        getRepoInstallation: (params: {
          owner: string;
          repo: string;
        }) => Promise<{ data: { id: number } }>;
      };
    };
  };
  getInstallationOctokit: (installationId: number) => Promise<OctokitIssuesClient>;
}

export interface CreateIssueOptions {
  appClient?: GitHubAppClientLike;
  octokitClient?: OctokitIssuesClient;
}

/**
 * Checks if an error corresponds to missing GitHub App permissions.
 */
export function isMissingIssuesPermissionError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const anyErr = err as {
    status?: number;
    statusCode?: number;
    message?: string;
    response?: { status?: number };
  };
  const status = anyErr.status ?? anyErr.statusCode ?? anyErr.response?.status;
  const message = anyErr.message || "";

  if (status === 403) return true;
  if (/Resource not accessible by integration/i.test(message)) return true;
  if (/lacks.*permission/i.test(message)) return true;
  if (/issues:.*write/i.test(message)) return true;
  return false;
}

/**
 * Dispatches an issue creation request to GitHub using the GitHub App.
 */
export async function createGitHubIssue(
  params: {
    owner: string;
    repo: string;
    title: string;
    body: string;
    labels?: readonly string[];
  },
  options: CreateIssueOptions = {},
): Promise<{ url: string; number: number }> {
  const { owner, repo, title, body, labels } = params;
  const maskedTitle = maskIssueText(title);
  const maskedBody = maskIssueText(body);
  const resolvedLabels =
    labels !== undefined ? normalizeIssueLabels(labels, []) : [...DEFAULT_ISSUE_LABELS];

  try {
    let client = options.octokitClient;

    if (!client) {
      const app =
        (options.appClient as unknown as ReturnType<typeof createGitHubAppClient>) ||
        createGitHubAppClient();
      let installationId: number;
      try {
        const { data: installation } = await app.octokit.rest.apps.getRepoInstallation({
          owner,
          repo,
        });
        installationId = installation.id;
      } catch (err: unknown) {
        if (isMissingIssuesPermissionError(err)) {
          throw new GitHubPermissionError(
            `The SecureFlow GitHub App lacks 'issues: write' permission on ${owner}/${repo}. Please grant 'Issues: Read and write' in the GitHub App settings.`,
          );
        }
        throw err;
      }

      client = (await app.getInstallationOctokit(installationId)) as unknown as OctokitIssuesClient;
    }

    const { data: issue } = await client.rest.issues.create({
      owner,
      repo,
      title: maskedTitle,
      body: maskedBody,
      ...(resolvedLabels.length > 0 ? { labels: resolvedLabels } : {}),
    });

    return {
      url: issue.html_url,
      number: issue.number,
    };
  } catch (err: unknown) {
    if (err instanceof GitHubPermissionError) {
      throw err;
    }
    if (isMissingIssuesPermissionError(err)) {
      throw new GitHubPermissionError(
        `The SecureFlow GitHub App lacks 'issues: write' permission on ${owner}/${repo}. Please grant 'Issues: Read and write' in the GitHub App settings.`,
      );
    }
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to create GitHub issue: ${message}`);
  }
}
