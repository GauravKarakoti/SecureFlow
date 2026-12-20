import { describe, it, expect, vi } from "vitest";
import {
  COMMIT_EMAIL_PRIVACY_RULE_ID,
  buildCommitEmailRemediation,
  fetchPullRequestCommitIdentities,
  inspectCommitEmails,
  isAllowlistedEmailDomain,
  isGitHubNoreplyEmail,
  isPrivateRepository,
  maskEmailAddress,
  normalizeAllowedDomains,
} from "./commit-email-privacy";

describe("Commit Email Privacy Check (#3001)", () => {
  it("recognizes GitHub noreply formats case-insensitively", () => {
    expect(isGitHubNoreplyEmail("123456+octocat@users.noreply.github.com")).toBe(true);
    expect(isGitHubNoreplyEmail("octocat@users.noreply.github.com")).toBe(true);
    expect(isGitHubNoreplyEmail("NOREPLY@GITHUB.COM")).toBe(true);
    expect(isGitHubNoreplyEmail("user@us.noreply.github.com")).toBe(true);
    expect(isGitHubNoreplyEmail("dev@gmail.com")).toBe(false);
    expect(isGitHubNoreplyEmail("noreply@evilgithub.com")).toBe(false);
  });

  it("normalizes and matches allowlisted domains safely without suffix spoofing", () => {
    expect(normalizeAllowedDomains(["@Acme.COM", " corp.example.org ", "acme.com"])).toEqual([
      "acme.com",
      "corp.example.org",
    ]);

    expect(isAllowlistedEmailDomain("alice@acme.com", ["acme.com"])).toBe(true);
    expect(isAllowlistedEmailDomain("alice@ACME.COM", ["@acme.com"])).toBe(true);
    expect(isAllowlistedEmailDomain("alice@evil-acme.com", ["acme.com"])).toBe(false);
    expect(isAllowlistedEmailDomain("alice@sub.acme.com", ["*.acme.com"])).toBe(true);
  });

  it("masks personal email local-parts while keeping domain intact", () => {
    expect(maskEmailAddress("jane.doe@gmail.com")).toBe("j***e@gmail.com");
    expect(maskEmailAddress("ab@yahoo.com")).toBe("a*@yahoo.com");
    expect(maskEmailAddress("x@outlook.com")).toBe("*@outlook.com");
  });

  it("skips inspection by default when opt-in rule is disabled", () => {
    const result = inspectCommitEmails(
      [
        {
          sha: "1111111aaaaaaaa",
          commit: {
            author: { name: "Jane", email: "jane.doe@gmail.com" },
            committer: { name: "Jane", email: "jane.doe@gmail.com" },
          },
        },
      ],
      { enabled: false, isPrivateRepo: false },
    );

    expect(result.findings).toEqual([]);
    expect(result.skippedReason).toBe("rule_disabled");
  });

  it("skips private repositories by default even when rule is enabled", () => {
    expect(isPrivateRepository({ private: true })).toBe(true);
    expect(isPrivateRepository({ visibility: "private" })).toBe(true);
    expect(isPrivateRepository({ private: false, visibility: "public" })).toBe(false);

    const result = inspectCommitEmails(
      [
        {
          sha: "2222222bbbbbbbb",
          commit: {
            author: { name: "Jane", email: "jane.doe@gmail.com" },
            committer: { name: "Jane", email: "jane.doe@gmail.com" },
          },
        },
      ],
      { enabled: true, isPrivateRepo: true },
    );

    expect(result.findings).toEqual([]);
    expect(result.skippedReason).toBe("private_repository");
  });

  it("never flags GitHub noreply or allowlisted company domains on public repos", () => {
    const result = inspectCommitEmails(
      [
        {
          sha: "3333333cccccccc",
          commit: {
            author: { name: "Alice", email: "alice@acme.com" },
            committer: { name: "GitHub", email: "noreply@github.com" },
          },
        },
        {
          sha: "4444444dddddddd",
          commit: {
            author: { name: "Bob", email: "9876543+bob@users.noreply.github.com" },
            committer: { name: "Bob", email: "9876543+bob@users.noreply.github.com" },
          },
        },
      ],
      {
        enabled: true,
        isPrivateRepo: false,
        allowedDomains: ["acme.com"],
      },
    );

    expect(result.findings).toEqual([]);
    expect(result.inspectedCommits).toBe(2);
  });

  it("flags personal author and committer emails, masks address, and includes noreply & rewrite steps", () => {
    const result = inspectCommitEmails(
      [
        {
          sha: "abc1234deadbeef",
          commit: {
            author: { name: "Personal Author", email: "john.smith@gmail.com" },
            committer: { name: "Personal Committer", email: "committer.personal@proton.me" },
          },
        },
        {
          sha: "def5678cafebabe",
          commit: {
            author: { name: "Personal Author", email: "john.smith@gmail.com" },
            committer: { name: "GitHub", email: "noreply@github.com" },
          },
        },
      ],
      {
        enabled: true,
        isPrivateRepo: false,
        allowedDomains: ["company.com"],
        repositoryId: "repo-1",
      },
    );

    expect(result.findings).toHaveLength(2);

    const authorFinding = result.findings.find((f) => f.domain === "gmail.com");
    const committerFinding = result.findings.find((f) => f.domain === "proton.me");

    expect(authorFinding).toBeDefined();
    expect(authorFinding!.ruleId).toBe(COMMIT_EMAIL_PRIVACY_RULE_ID);
    expect(authorFinding!.category).toBe("privacy");
    expect(authorFinding!.maskedEmail).toBe("j***h@gmail.com");
    expect(authorFinding!.roles).toEqual(["author"]);
    expect(authorFinding!.commitShas).toEqual(["abc1234", "def5678"]);
    // Never expose raw personal email anywhere in finding output
    expect(JSON.stringify(authorFinding)).not.toContain("john.smith@gmail.com");
    expect(authorFinding!.remediation).toContain("users.noreply.github.com");
    expect(authorFinding!.remediation).toContain("git commit --amend --reset-author");
    expect(authorFinding!.remediation).toContain("git push --force-with-lease");

    expect(committerFinding).toBeDefined();
    expect(committerFinding!.roles).toEqual(["committer"]);
    expect(committerFinding!.maskedEmail).toBe("c***l@proton.me");
    expect(JSON.stringify(committerFinding)).not.toContain("committer.personal@proton.me");
  });

  it("includes both roles when the same personal email is used as author and committer", () => {
    const result = inspectCommitEmails(
      [
        {
          sha: "9999999ffffffff",
          commit: {
            author: { email: "dev@personal.org" },
            committer: { email: "dev@personal.org" },
          },
        },
      ],
      { enabled: true, isPrivateRepo: false },
    );

    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.roles).toEqual(["author", "committer"]);
    expect(buildCommitEmailRemediation(["author", "committer"])).toContain("author and committer");
  });

  it("paginates Octokit pulls.listCommits cleanly", async () => {
    const listCommits = vi
      .fn()
      .mockResolvedValueOnce({
        data: Array.from({ length: 100 }, (_, i) => ({
          sha: `sha-${i}`,
          commit: { author: { email: `user${i}@users.noreply.github.com` } },
        })),
      })
      .mockResolvedValueOnce({
        data: [
          {
            sha: "sha-final",
            commit: { author: { email: "leak@gmail.com" } },
          },
        ],
      });

    const commits = await fetchPullRequestCommitIdentities(
      { rest: { pulls: { listCommits } } },
      { owner: "acme", repo: "web", pullNumber: 42 },
    );

    expect(listCommits).toHaveBeenCalledTimes(2);
    expect(commits).toHaveLength(101);
    expect(commits[100]!.authorEmail).toBe("leak@gmail.com");
  });
});
