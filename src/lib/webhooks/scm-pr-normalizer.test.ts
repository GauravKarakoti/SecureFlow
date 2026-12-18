import { describe, expect, it } from "vitest";
import { computeBitbucketHmac } from "./bitbucket-verification";
import { verifyAndNormalizeScmPrWebhook } from "./scm-pr-normalizer";

describe("scm-pr-normalizer", () => {
  it("verifies GitLab token and normalizes Merge Request Hook into NormalizedScmPrEvent", () => {
    const rawBody = JSON.stringify({
      project: { path_with_namespace: "acme/secureflow-api" },
      user: { username: "alice" },
      object_attributes: {
        iid: 42,
        title: "Fix SQL injection",
        action: "open",
        source_branch: "fix/sqli",
        target_branch: "main",
        url: "https://gitlab.example.com/acme/secureflow-api/-/merge_requests/42",
        last_commit: { id: "deadbeef1234" },
      },
    });

    const result = verifyAndNormalizeScmPrWebhook({
      provider: "gitlab",
      secret: "gl-secret-123",
      rawBody,
      headers: {
        "x-gitlab-token": "gl-secret-123",
        "x-gitlab-event": "Merge Request Hook",
      },
    });

    expect(result).toEqual({
      status: "accepted",
      event: {
        provider: "gitlab",
        action: "opened",
        prNumber: 42,
        title: "Fix SQL injection",
        repositorySlug: "acme/secureflow-api",
        headSha: "deadbeef1234",
        sourceBranch: "fix/sqli",
        baseBranch: "main",
        author: "alice",
        url: "https://gitlab.example.com/acme/secureflow-api/-/merge_requests/42",
      },
    });
  });

  it("verifies Bitbucket HMAC signature and normalizes pullrequest:updated", () => {
    const secret = "bb-hmac-secret";
    const rawBody = JSON.stringify({
      repository: { full_name: "acme/core-service" },
      actor: { nickname: "bob" },
      pullrequest: {
        id: 19,
        title: "Update auth middleware",
        source: {
          branch: { name: "feat/auth" },
          commit: { hash: "cafe9988" },
        },
        destination: {
          branch: { name: "develop" },
        },
        links: {
          html: { href: "https://bitbucket.org/acme/core-service/pull-requests/19" },
        },
      },
    });
    const sig = `sha256=${computeBitbucketHmac(secret, rawBody)}`;

    const result = verifyAndNormalizeScmPrWebhook({
      provider: "bitbucket",
      secret,
      rawBody,
      headers: {
        "x-hub-signature": sig,
        "x-event-key": "pullrequest:updated",
      },
    });

    expect(result).toEqual({
      status: "accepted",
      event: {
        provider: "bitbucket",
        action: "synchronize",
        prNumber: 19,
        title: "Update auth middleware",
        repositorySlug: "acme/core-service",
        headSha: "cafe9988",
        sourceBranch: "feat/auth",
        baseBranch: "develop",
        author: "bob",
        url: "https://bitbucket.org/acme/core-service/pull-requests/19",
      },
    });
  });

  it("rejects invalid GitLab tokens and Bitbucket HMAC signatures before parsing JSON", () => {
    const gitlabRes = verifyAndNormalizeScmPrWebhook({
      provider: "gitlab",
      secret: "expected-secret",
      rawBody: "not-even-json{",
      headers: { "x-gitlab-token": "wrong-secret", "x-gitlab-event": "Merge Request Hook" },
    });
    expect(gitlabRes.status).toBe("unauthorized");

    const bitbucketRes = verifyAndNormalizeScmPrWebhook({
      provider: "bitbucket",
      secret: "expected-secret",
      rawBody: "not-even-json{",
      headers: { "x-hub-signature": "sha256=0000", "x-event-key": "pullrequest:created" },
    });
    expect(bitbucketRes.status).toBe("unauthorized");
  });

  it("ignores unsupported events and closed MR/PR actions", () => {
    const unsupportedGitLab = verifyAndNormalizeScmPrWebhook({
      provider: "gitlab",
      secret: "s",
      rawBody: "{}",
      headers: { "x-gitlab-token": "s", "x-gitlab-event": "Wiki Page Hook" },
    });
    expect(unsupportedGitLab.status).toBe("ignored");

    const closedMrBody = JSON.stringify({
      project: { path_with_namespace: "acme/repo" },
      object_attributes: { iid: 1, action: "close", last_commit: { id: "abc" } },
    });
    const closedMr = verifyAndNormalizeScmPrWebhook({
      provider: "gitlab",
      secret: "s",
      rawBody: closedMrBody,
      headers: { "x-gitlab-token": "s", "x-gitlab-event": "Merge Request Hook" },
    });
    expect(closedMr.status).toBe("ignored");
  });
});
