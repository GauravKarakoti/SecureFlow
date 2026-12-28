import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { normalizeSeverity, type Severity } from "@/lib/severity";

/**
 * Commit Email Privacy Check (#3001)
 *
 * Inspects commit author and committer emails on pull requests of public
 * repositories (when opted in) and flags non-noreply addresses outside any
 * configured allowlisted domains.
 *
 * Private repositories are skipped by default, GitHub noreply addresses and
 * allowlisted company domains are never flagged, raw local-parts are masked in
 * findings, and remediation explains both configuring a GitHub noreply address
 * and rewriting commit email history.
 */

export const COMMIT_EMAIL_PRIVACY_RULE_ID = "PRIV_COMMIT_PERSONAL_EMAIL";
export const COMMIT_EMAIL_PRIVACY_CWE = "CWE-200";
export const DEFAULT_COMMIT_EMAIL_SEVERITY: Severity = "MEDIUM";
const MAX_FETCHED_COMMITS = 250;

export type CommitIdentityRole = "author" | "committer";

export interface PullRequestCommitIdentityInput {
  sha?: string | null;
  authorName?: string | null;
  authorEmail?: string | null;
  authorLogin?: string | null;
  committerName?: string | null;
  committerEmail?: string | null;
  committerLogin?: string | null;
  message?: string | null;
}

export interface CommitEmailCheckOptions {
  /** Opt-in per repository / config flag. Defaults to false. */
  enabled?: boolean;
  /** Repository visibility: private repositories are skipped unless includePrivateRepos is true. */
  isPrivateRepo?: boolean;
  /** Optional explicit override to run even on private repositories. Defaults to false. */
  includePrivateRepos?: boolean;
  /** Domains that are allowed (e.g. company domains like "acme.com"). */
  allowedDomains?: readonly string[];
  /** Severity to assign when flagged. Defaults to "MEDIUM". */
  severity?: Severity | string;
  /** Repository ID used for deterministic fingerprints. */
  repositoryId?: string;
}

export interface CommitEmailFinding {
  ruleId: typeof COMMIT_EMAIL_PRIVACY_RULE_ID;
  type: "Privacy";
  category: "privacy";
  severity: Severity;
  confidence: "HIGH";
  confidenceReason: string;
  description: string;
  explanation: string;
  remediation: string;
  guidance: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  codeSnippet: string;
  matchedSignatures: string[];
  cwe: typeof COMMIT_EMAIL_PRIVACY_CWE;
  fingerprint: string;
  dynamicFingerprint: string;
  /** Normalized metadata (never exposes unmasked full personal email). */
  maskedEmail: string;
  domain: string;
  roles: CommitIdentityRole[];
  commitShas: string[];
}

export interface CommitEmailInspectionResult {
  findings: CommitEmailFinding[];
  inspectedCommits: number;
  skippedReason?: "rule_disabled" | "private_repository" | "no_commits";
}

export interface GitHubPullCommitRecord {
  sha?: string | null;
  commit?: {
    author?: { name?: string | null; email?: string | null } | null;
    committer?: { name?: string | null; email?: string | null } | null;
    message?: string | null;
  } | null;
  author?: {
    name?: string | null;
    email?: string | null;
    login?: string | null;
  } | null;
  committer?: {
    name?: string | null;
    email?: string | null;
    login?: string | null;
  } | null;
}

/**
 * Determine whether repository metadata represents a private repository.
 */
export function isPrivateRepository(
  repo?: {
    private?: boolean | null;
    visibility?: string | null;
  } | null,
): boolean {
  if (!repo) return false;
  if (repo.private === true) return true;
  if (typeof repo.visibility === "string" && repo.visibility.trim().toLowerCase() === "private") {
    return true;
  }
  return false;
}

/**
 * Normalizes a single domain string (e.g. "  @Acme.COM.  " -> "acme.com").
 */
export function normalizeEmailDomain(domain: string): string {
  return domain.trim().replace(/^@+/, "").replace(/\.+$/, "").toLowerCase();
}

/**
 * Parses and deduplicates a list of allowed domains (strings or comma/newline separated).
 */
export function normalizeAllowedDomains(domains?: readonly string[] | null): string[] {
  if (!Array.isArray(domains)) return [];
  const unique = new Set<string>();
  for (const raw of domains) {
    if (typeof raw !== "string") continue;
    for (const part of raw.split(/[\s,;]+/)) {
      const normalized = normalizeEmailDomain(part);
      if (normalized && normalized.includes(".")) {
        unique.add(normalized);
      }
    }
  }
  return Array.from(unique);
}

/**
 * Extracts and normalizes an email address (returns null if invalid).
 */
export function normalizeEmailAddress(raw?: string | null): {
  email: string;
  localPart: string;
  domain: string;
} | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/^<+|>+$/g, "");
  const atIndex = trimmed.lastIndexOf("@");
  if (atIndex <= 0 || atIndex === trimmed.length - 1) return null;
  const localPart = trimmed.slice(0, atIndex).trim();
  const domain = normalizeEmailDomain(trimmed.slice(atIndex + 1));
  if (!localPart || !domain || !domain.includes(".") || /\s/.test(localPart)) {
    return null;
  }
  return {
    email: `${localPart.toLowerCase()}@${domain}`,
    localPart,
    domain,
  };
}

/**
 * Returns true if the address is an official GitHub noreply email
 * (e.g. `12345+user@users.noreply.github.com`, `user@users.noreply.github.com`,
 * or `noreply@github.com`).
 */
export function isGitHubNoreplyEmail(rawEmail?: string | null): boolean {
  const parsed = normalizeEmailAddress(rawEmail);
  if (!parsed) return false;

  if (parsed.email === "noreply@github.com") {
    return true;
  }
  if (
    parsed.domain === "users.noreply.github.com" ||
    parsed.domain.endsWith(".noreply.github.com")
  ) {
    return true;
  }
  return false;
}

/**
 * Returns true if the email's domain matches any entry in `allowedDomains`.
 * Supports exact domains (`acme.com`) and leading wildcard subdomains (`*.acme.com`).
 */
export function isAllowlistedEmailDomain(
  rawEmail?: string | null,
  allowedDomains?: readonly string[] | null,
): boolean {
  const parsed = normalizeEmailAddress(rawEmail);
  if (!parsed) return false;
  const normalizedAllowlist = normalizeAllowedDomains(allowedDomains);
  for (const allowed of normalizedAllowlist) {
    if (allowed.startsWith("*.")) {
      const base = allowed.slice(2);
      if (parsed.domain === base || parsed.domain.endsWith(`.${base}`)) {
        return true;
      }
    } else if (parsed.domain === allowed) {
      return true;
    }
  }
  return false;
}

/**
 * Masks the local-part of an email address so findings do not leak the full
 * personal address in public PR comments or audit output (e.g. `j***e@gmail.com`).
 */
export function maskEmailAddress(rawEmail: string): string {
  const parsed = normalizeEmailAddress(rawEmail);
  if (!parsed) return "***";
  const { localPart, domain } = parsed;
  if (localPart.length <= 1) {
    return `*@${domain}`;
  }
  if (localPart.length === 2) {
    return `${localPart[0]}*@${domain}`;
  }
  return `${localPart[0]}***${localPart[localPart.length - 1]}@${domain}`;
}

export function buildCommitEmailRemediation(roles: readonly CommitIdentityRole[]): string {
  const roleLabel = roles.length > 1 ? "author and committer" : (roles[0] ?? "author");
  return [
    `1. **Configure a GitHub noreply email** so future commits do not expose a personal address (${roleLabel}):`,
    `   - In GitHub: **Settings → Emails**, enable **Keep my email addresses private**, and copy your \`<id>+<username>@users.noreply.github.com\` address.`,
    `   - Configure Git locally:`,
    `     \`\`\`bash`,
    `     git config --global user.email "<id>+<username>@users.noreply.github.com"`,
    `     \`\`\``,
    `2. **Rewrite the commit email on this PR branch** before merging:`,
    `   - For the latest commit only:`,
    `     \`\`\`bash`,
    `     git commit --amend --reset-author --no-edit`,
    `     \`\`\``,
    `   - For multiple commits on the branch:`,
    `     \`\`\`bash`,
    `     git rebase -i origin/<base-branch> --exec 'git commit --amend --reset-author --no-edit'`,
    `     \`\`\``,
    `   - Push the rewritten history to your PR branch:`,
    `     \`\`\`bash`,
    `     git push --force-with-lease`,
    `     \`\`\``,
  ].join("\n");
}

/**
 * Normalizes commits returned by GitHub's `pulls.listCommits` API or webhook
 * payloads into a uniform structure.
 */
export function extractCommitIdentities(
  records: ReadonlyArray<GitHubPullCommitRecord | PullRequestCommitIdentityInput>,
): PullRequestCommitIdentityInput[] {
  const normalized: PullRequestCommitIdentityInput[] = [];
  for (const record of records) {
    if (!record || typeof record !== "object") continue;
    const sha = typeof record.sha === "string" ? record.sha.trim() : null;
    if ("commit" in record && record.commit && typeof record.commit === "object") {
      normalized.push({
        sha,
        authorName: record.commit.author?.name ?? record.author?.name ?? null,
        authorEmail: record.commit.author?.email ?? record.author?.email ?? null,
        authorLogin: record.author?.login ?? null,
        committerName: record.commit.committer?.name ?? record.committer?.name ?? null,
        committerEmail: record.commit.committer?.email ?? record.committer?.email ?? null,
        committerLogin: record.committer?.login ?? null,
        message: record.commit.message ?? (record as { message?: string | null }).message ?? null,
      });
    } else {
      const flat = record as PullRequestCommitIdentityInput;
      normalized.push({
        sha,
        authorName: flat.authorName ?? null,
        authorEmail: flat.authorEmail ?? null,
        authorLogin: flat.authorLogin ?? null,
        committerName: flat.committerName ?? null,
        committerEmail: flat.committerEmail ?? null,
        committerLogin: flat.committerLogin ?? null,
        message: flat.message ?? null,
      });
    }
  }
  return normalized;
}

/**
 * Fetches pull request commit author/committer identities using Octokit.
 * Returns normalized commit records (capped at 250 commits).
 */
export async function fetchPullRequestCommitIdentities(
  octokit: {
    rest?: {
      pulls?: {
        listCommits?: (args: {
          owner: string;
          repo: string;
          pull_number: number;
          per_page?: number;
          page?: number;
        }) => Promise<{ data?: GitHubPullCommitRecord[] }>;
      };
    };
  },
  params: { owner: string; repo: string; pullNumber: number },
): Promise<PullRequestCommitIdentityInput[]> {
  const listCommits = octokit?.rest?.pulls?.listCommits;
  if (typeof listCommits !== "function") return [];

  const collected: GitHubPullCommitRecord[] = [];
  const perPage = 100;
  let page = 1;

  while (collected.length < MAX_FETCHED_COMMITS) {
    const response = await listCommits({
      owner: params.owner,
      repo: params.repo,
      pull_number: params.pullNumber,
      per_page: perPage,
      page,
    });
    const batch = Array.isArray(response?.data) ? response.data : [];
    if (batch.length === 0) break;
    collected.push(...batch);
    if (batch.length < perPage) break;
    page += 1;
  }

  return extractCommitIdentities(collected.slice(0, MAX_FETCHED_COMMITS));
}

/**
 * Inspects PR commits and flags non-noreply, non-allowlisted author/committer
 * email addresses when opted in on public repositories.
 */
export function inspectCommitEmails(
  commits: ReadonlyArray<GitHubPullCommitRecord | PullRequestCommitIdentityInput>,
  options: CommitEmailCheckOptions = {},
): CommitEmailInspectionResult {
  if (!options.enabled) {
    return {
      findings: [],
      inspectedCommits: 0,
      skippedReason: "rule_disabled",
    };
  }

  if (options.isPrivateRepo && !options.includePrivateRepos) {
    return {
      findings: [],
      inspectedCommits: 0,
      skippedReason: "private_repository",
    };
  }

  const normalizedCommits = extractCommitIdentities(commits);
  if (normalizedCommits.length === 0) {
    return {
      findings: [],
      inspectedCommits: 0,
      skippedReason: "no_commits",
    };
  }

  const severity = normalizeSeverity(options.severity, DEFAULT_COMMIT_EMAIL_SEVERITY);
  const repositoryId = options.repositoryId ?? "";
  const allowedDomains = normalizeAllowedDomains(options.allowedDomains);

  // Aggregate findings per normalized email so repeated commits by the same
  // exposed personal address produce one clear, deduplicated finding listing
  // every affected commit SHA and role.
  const flaggedByEmail = new Map<
    string,
    {
      domain: string;
      maskedEmail: string;
      roles: Set<CommitIdentityRole>;
      shas: string[];
    }
  >();

  for (const commit of normalizedCommits) {
    const shortSha = commit.sha ? commit.sha.slice(0, 7) : "unknown";
    const candidates: Array<{ role: CommitIdentityRole; email?: string | null }> = [
      { role: "author", email: commit.authorEmail },
      { role: "committer", email: commit.committerEmail },
    ];

    for (const candidate of candidates) {
      const parsed = normalizeEmailAddress(candidate.email);
      if (!parsed) continue;
      if (isGitHubNoreplyEmail(parsed.email)) continue;
      if (isAllowlistedEmailDomain(parsed.email, allowedDomains)) continue;

      let entry = flaggedByEmail.get(parsed.email);
      if (!entry) {
        entry = {
          domain: parsed.domain,
          maskedEmail: maskEmailAddress(parsed.email),
          roles: new Set<CommitIdentityRole>(),
          shas: [],
        };
        flaggedByEmail.set(parsed.email, entry);
      }
      entry.roles.add(candidate.role);
      if (!entry.shas.includes(shortSha)) {
        entry.shas.push(shortSha);
      }
    }
  }

  const findings: CommitEmailFinding[] = [];
  for (const entry of flaggedByEmail.values()) {
    const roles = Array.from(entry.roles).sort() as CommitIdentityRole[];
    const roleText = roles.length > 1 ? "author & committer" : roles[0]!;
    const commitPreview =
      entry.shas.length <= 3
        ? entry.shas.join(", ")
        : `${entry.shas.slice(0, 3).join(", ")} (+${entry.shas.length - 3} more)`;
    const fileLocation = `commit-metadata:${entry.shas[0] ?? "pr"}`;
    const codeSnippet = `commit=${commitPreview} role=${roleText} email=${entry.maskedEmail}`;
    const remediation = buildCommitEmailRemediation(roles);
    const description = `[${COMMIT_EMAIL_PRIVACY_RULE_ID}] (${COMMIT_EMAIL_PRIVACY_CWE}) Personal commit email (${entry.maskedEmail}) detected in PR commit ${roleText} metadata (${commitPreview}) on a public repository. Permanently exposes contributor email history once merged.`;
    const explanation = `Commit ${roleText} metadata in ${commitPreview} uses a non-noreply address (${entry.maskedEmail}) on a public repository. Git commit history is immutable after merge, which permanently exposes personal addresses to scrapers unless rewritten before merging or replaced with a GitHub noreply / allowlisted company domain.`;

    const standardFp = computeFingerprint(repositoryId, fileLocation, "Privacy", codeSnippet);
    const dynFp = computeDynamicFingerprint(repositoryId, fileLocation, "Privacy", codeSnippet);

    findings.push({
      ruleId: COMMIT_EMAIL_PRIVACY_RULE_ID,
      type: "Privacy",
      category: "privacy",
      severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic commit email privacy check: ${COMMIT_EMAIL_PRIVACY_RULE_ID}`,
      description,
      explanation,
      remediation,
      guidance: remediation,
      fileLocation,
      lineStart: 1,
      lineEnd: 1,
      codeSnippet,
      matchedSignatures: [COMMIT_EMAIL_PRIVACY_RULE_ID],
      cwe: COMMIT_EMAIL_PRIVACY_CWE,
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
      maskedEmail: entry.maskedEmail,
      domain: entry.domain,
      roles,
      commitShas: entry.shas,
    });
  }

  return {
    findings,
    inspectedCommits: normalizedCommits.length,
  };
}
