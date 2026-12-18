export interface ParsedGitHubPr {
  owner: string;
  repo: string;
  fullName: string;
  prNumber: number;
}

/**
 * Detects a GitHub Pull Request URL (`https://github.com/:owner/:repo/pull/:number`).
 * Returns null for issues, repo homepages, settings pages, or non-GitHub hosts.
 */
export function parseGitHubPullRequestUrl(rawUrl: string): ParsedGitHubPr | null {
  if (!rawUrl || typeof rawUrl !== "string") return null;
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return null;
  }

  if (url.protocol !== "https:" || url.hostname.toLowerCase() !== "github.com") {
    return null;
  }

  const match = /^\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/pull\/(\d+)(?:\/|$)/.exec(url.pathname);
  if (!match) return null;

  const owner = match[1]!;
  const repo = match[2]!;
  const prNumber = Number(match[3]);
  if (!Number.isInteger(prNumber) || prNumber <= 0) return null;

  return {
    owner,
    repo,
    fullName: `${owner}/${repo}`,
    prNumber,
  };
}
