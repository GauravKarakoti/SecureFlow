import { ownersForPath, parseCodeOwners, type CodeOwnerRule } from "./codeowners";

/**
 * CODEOWNERS-Aware Security Reviewer Router (#2320)
 *
 * Routes findings and blocked PRs to the highest-precedence code owners
 * using GitHub last-match-wins semantics, separates @user vs @org/team slugs,
 * excludes the PR author, and falls back to default security reviewers.
 */

export interface ReviewerRoutingInput {
  filePaths: readonly string[];
  codeOwnersText?: string;
  rules?: readonly CodeOwnerRule[];
  fallbackReviewers?: readonly string[];
  excludeAuthor?: string;
  maxReviewers?: number;
}

export interface ReviewerRoutingResult {
  reviewers: string[];
  teamReviewers: string[];
  emailOwners: string[];
  unownedPaths: string[];
  matchedByPath: Record<string, string[]>;
  usedFallback: boolean;
}

function normalizeRepoPath(filePath: string): string {
  return filePath.replace(/\\/g, "/").replace(/^\/+/, "").replace(/^\.\//, "");
}

function normalizeHandle(handle: string): string {
  return handle.trim().replace(/^@/, "");
}

/**
 * Route security reviewers across modified paths using CODEOWNERS precedence and fallback defaults.
 */
export function routeSecurityReviewers(input: ReviewerRoutingInput): ReviewerRoutingResult {
  const rules = input.rules ?? parseCodeOwners(input.codeOwnersText ?? "");
  const maxReviewers = Math.max(1, input.maxReviewers ?? 5);
  const excluded = input.excludeAuthor ? normalizeHandle(input.excludeAuthor).toLowerCase() : null;

  const userSet = new Set<string>();
  const teamSet = new Set<string>();
  const emailSet = new Set<string>();
  const unownedPaths: string[] = [];
  const matchedByPath: Record<string, string[]> = {};

  const addOwner = (owner: string) => {
    const trimmed = owner.trim();
    if (!trimmed) return;

    if (trimmed.startsWith("@")) {
      const withoutAt = trimmed.slice(1);
      const slashIdx = withoutAt.indexOf("/");
      if (slashIdx > 0) {
        const teamSlug = withoutAt.slice(slashIdx + 1);
        if (teamSlug) teamSet.add(teamSlug);
      } else {
        if (excluded && withoutAt.toLowerCase() === excluded) return;
        userSet.add(withoutAt);
      }
      return;
    }

    if (trimmed.includes("@")) {
      emailSet.add(trimmed);
    }
  };

  for (const rawPath of input.filePaths) {
    const normalized = normalizeRepoPath(rawPath);
    if (!normalized) continue;

    const owners = ownersForPath(rules, normalized);
    if (owners.length === 0) {
      unownedPaths.push(normalized);
      continue;
    }

    matchedByPath[normalized] = [...owners];
    for (const owner of owners) {
      addOwner(owner);
    }
  }

  let usedFallback = false;
  if (
    (unownedPaths.length > 0 || (userSet.size === 0 && teamSet.size === 0)) &&
    input.fallbackReviewers?.length
  ) {
    for (const fb of input.fallbackReviewers) {
      addOwner(fb);
      usedFallback = true;
    }
  }

  // Cap combined reviewers + teamReviewers at maxReviewers (prioritizing individual reviewers)
  const reviewers = [...userSet].slice(0, maxReviewers);
  const remainingSlots = Math.max(0, maxReviewers - reviewers.length);
  const teamReviewers = [...teamSet].slice(0, remainingSlots);

  return {
    reviewers,
    teamReviewers,
    emailOwners: [...emailSet],
    unownedPaths,
    matchedByPath,
    usedFallback,
  };
}
