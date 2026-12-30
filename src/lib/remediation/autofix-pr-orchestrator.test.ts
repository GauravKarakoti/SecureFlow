import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { isAutofixAllowed, parseSecureFlowConfig } from "@/lib/scanner/gate-config";
import { AUTOFIX_CODEMOD_IDS } from "./autofix-codemods";
import {
  AUTOFIX_PR_CREATED_ACTION,
  AUTOFIX_PR_FAILED_ACTION,
  runDeterministicAutofixPr,
  verifyAutofixResolution,
  type AutofixOctokitClient,
} from "./autofix-pr-orchestrator";

const { authMock, canMock, resolveRoleMock, prismaMock, getCredsMock, octokitMock } = vi.hoisted(
  () => ({
    authMock: vi.fn(),
    canMock: vi.fn(),
    resolveRoleMock: vi.fn(),
    prismaMock: {
      finding: { findFirst: vi.fn() },
      auditLog: { findMany: vi.fn(), create: vi.fn() },
      remediationPatch: { upsert: vi.fn() },
    },
    getCredsMock: vi.fn(() => ({ appId: "1", privateKey: "pem" })),
    octokitMock: {
      rest: {
        apps: { getRepoInstallation: vi.fn().mockResolvedValue({ data: { id: 99 } }) },
      },
    },
  }),
);

vi.mock("@/auth", () => ({ auth: authMock }));
vi.mock("@/lib/auth/permissions", () => ({ can: canMock }));
vi.mock("@/lib/auth/org-role", () => ({ resolveUserWithOrgRole: resolveRoleMock }));
vi.mock("@/lib/prisma", () => ({ default: prismaMock }));
vi.mock("@/lib/github/app-auth", () => ({ getGitHubAppCredentials: getCredsMock }));

let currentRouteOctokit: unknown = null;
vi.mock("octokit", () => ({
  App: class MockApp {
    octokit = octokitMock;
    async getInstallationOctokit() {
      return currentRouteOctokit;
    }
  },
}));

import { GET, POST } from "@/app/api/findings/[id]/autofix/route";

function createMockOctokit(filesBySha: Record<string, string>, baseSecureFlowJson?: string) {
  let blobSeq = 1;
  const createdContents: Record<string, string> = {};
  const trees: Record<string, Array<{ path: string; type: string; mode: string; sha: string }>> = {
    "base-tree-sha": [{ path: "src", type: "tree", mode: "040000", sha: "src-tree-sha" }],
    "src-tree-sha": [{ path: "http", type: "tree", mode: "040000", sha: "http-tree-sha" }],
    "http-tree-sha": [{ path: "client.ts", type: "blob", mode: "100644", sha: "orig-blob-sha" }],
  };

  const commits: Record<string, { tree: { sha: string } }> = {
    "base-commit-sha": { tree: { sha: "base-tree-sha" } },
  };
  const refs: Record<string, string> = {
    "heads/main": "base-commit-sha",
  };

  const mock = {
    rest: {
      repos: {
        get: vi.fn().mockResolvedValue({ data: { default_branch: "main" } }),
        getContent: vi.fn().mockImplementation(async () => {
          if (!baseSecureFlowJson) {
            throw Object.assign(new Error("Not Found"), { status: 404 });
          }
          return {
            data: {
              content: Buffer.from(baseSecureFlowJson, "utf8").toString("base64"),
              encoding: "base64",
            },
          };
        }),
      },
      git: {
        getRef: vi.fn().mockImplementation(async ({ ref }: { ref: string }) => {
          const sha = refs[ref];
          if (!sha) throw Object.assign(new Error("Missing ref"), { status: 404 });
          return { data: { object: { sha } } };
        }),
        getCommit: vi.fn().mockImplementation(async ({ commit_sha }: { commit_sha: string }) => {
          return { data: commits[commit_sha] ?? commits["base-commit-sha"]! };
        }),
        getTree: vi.fn().mockImplementation(async ({ tree_sha }: { tree_sha: string }) => {
          return { data: { tree: trees[tree_sha] ?? [] } };
        }),
        getBlob: vi.fn().mockImplementation(async ({ file_sha }: { file_sha: string }) => {
          const content = createdContents[file_sha] ?? filesBySha[file_sha] ?? "";
          return { data: { content, encoding: "utf8" } };
        }),
        createBlob: vi.fn().mockImplementation(async ({ content }: { content: string }) => {
          const sha = `blob-${blobSeq++}`;
          createdContents[sha] = content;
          return { data: { sha } };
        }),
        createTree: vi
          .fn()
          .mockImplementation(async ({ tree }: { tree: Array<{ path: string; sha: string }> }) => {
            const updatedBlobSha = tree[0]!.sha;
            trees["patched-http-tree"] = [
              { path: "client.ts", type: "blob", mode: "100644", sha: updatedBlobSha },
            ];
            trees["patched-src-tree"] = [
              { path: "http", type: "tree", mode: "040000", sha: "patched-http-tree" },
            ];
            trees["patched-root-tree"] = [
              { path: "src", type: "tree", mode: "040000", sha: "patched-src-tree" },
            ];
            return { data: { sha: "patched-root-tree" } };
          }),
        createCommit: vi.fn().mockImplementation(async ({ tree }: { tree: string }) => {
          commits["patched-commit-sha"] = { tree: { sha: tree } };
          return { data: { sha: "patched-commit-sha" } };
        }),
        createRef: vi
          .fn()
          .mockImplementation(async ({ ref, sha }: { ref: string; sha: string }) => {
            refs[ref] = sha;
            return { data: {} };
          }),
        deleteRef: vi.fn().mockImplementation(async ({ ref }: { ref: string }) => {
          delete refs[ref];
          return { data: {} };
        }),
      },
      pulls: {
        create: vi.fn().mockResolvedValue({
          data: {
            number: 88,
            html_url: "https://github.com/acme/app/pull/88",
          },
        }),
      },
      issues: {
        addLabels: vi.fn().mockResolvedValue({ data: [] }),
      },
    },
  };

  return mock as unknown as AutofixOctokitClient & typeof mock;
}

describe("Deterministic Autofix PR Orchestrator (#3263)", () => {
  const vulnerableTlsSource = [
    'import https from "node:https";',
    "export const agent = new https.Agent({ rejectUnauthorized: false });",
    "",
  ].join("\n");

  const finding = {
    id: "finding-tls-01",
    ruleId: "SEC_JS_TLS_REJECT_UNAUTHORIZED",
    type: "Insecure Transport",
    cwe: "CWE-295",
    fileLocation: "src/http/client.ts",
    lineStart: 2,
    codeSnippet: "export const agent = new https.Agent({ rejectUnauthorized: false });",
  };

  beforeEach(() => {
    vi.clearAllMocks();
    canMock.mockReturnValue(true);
    resolveRoleMock.mockImplementation(async (u) => ({ ...u, orgRole: "ADMIN" }));
  });

  it("requires explicit per-repo and per-rule opt-in before modifying anything", async () => {
    // Unconfigured repo defaults to disabled
    const defaultCfg = parseSecureFlowConfig("{}");
    expect(isAutofixAllowed(defaultCfg, AUTOFIX_CODEMOD_IDS.TLS_VERIFICATION)).toBe(false);

    // Repo enabled, but only COOKIE_FLAGS rule opted in
    const partialCfg = parseSecureFlowConfig(
      JSON.stringify({
        autofix: { enabled: true, enabledRules: ["AUTOFIX_COOKIE_FLAGS"] },
      }),
    );
    expect(isAutofixAllowed(partialCfg, AUTOFIX_CODEMOD_IDS.COOKIE_FLAGS)).toBe(true);
    expect(isAutofixAllowed(partialCfg, AUTOFIX_CODEMOD_IDS.TLS_VERIFICATION)).toBe(false);

    const octokit = createMockOctokit(
      { "orig-blob-sha": vulnerableTlsSource },
      JSON.stringify({ autofix: { enabled: true, enabledRules: ["AUTOFIX_COOKIE_FLAGS"] } }),
    );
    const result = await runDeterministicAutofixPr({
      userId: "user-1",
      approved: true,
      owner: "acme",
      repo: "app",
      finding,
      octokit,
      prismaClient: prismaMock,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.status).toBe(403);
      expect(result.branchDeleted).toBe(false);
    }
    expect(octokit.rest.git.createRef).not.toHaveBeenCalled();
    expect(octokit.rest.pulls.create).not.toHaveBeenCalled();
  });

  it("creates branch, verifies finding disappeared with zero new findings, and opens labeled finding-linked PR", async () => {
    const octokit = createMockOctokit(
      { "orig-blob-sha": vulnerableTlsSource },
      JSON.stringify({
        autofix: { enabled: true, enabledRules: ["AUTOFIX_TLS_VERIFICATION"] },
      }),
    );

    const result = await runDeterministicAutofixPr({
      userId: "user-1",
      approved: true,
      owner: "acme",
      repo: "app",
      finding,
      appUrl: "https://secureflow.example.com",
      octokit,
      prismaClient: prismaMock,
    });

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.verification.passed).toBe(true);
      expect(result.verification.targetDisappeared).toBe(true);
      expect(result.verification.newFindingsCount).toBe(0);
      expect(result.pullRequestUrl).toBe("https://github.com/acme/app/pull/88");
      expect(result.labels).toEqual(["security", "secureflow-autofix"]);
    }

    expect(octokit.rest.git.createRef).toHaveBeenCalledTimes(1);
    expect(octokit.rest.git.deleteRef).not.toHaveBeenCalled();
    expect(octokit.rest.pulls.create).toHaveBeenCalledWith(
      expect.objectContaining({
        head: expect.stringMatching(/^secureflow\/autofix-/),
        base: "main",
        body: expect.stringContaining(
          "https://secureflow.example.com/dashboard/findings/finding-tls-01",
        ),
      }),
    );
    expect(octokit.rest.issues.addLabels).toHaveBeenCalledWith(
      expect.objectContaining({
        issue_number: 88,
        labels: ["security", "secureflow-autofix"],
      }),
    );
    expect(prismaMock.auditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: AUTOFIX_PR_CREATED_ACTION,
          resource: "finding:finding-tls-01",
        }),
      }),
    );
  });

  it("deletes temporary branch and reports failure to dashboard if verification finds remaining or newly introduced flaws", async () => {
    const octokit = createMockOctokit(
      { "orig-blob-sha": vulnerableTlsSource },
      JSON.stringify({
        autofix: { enabled: true, enabledRules: ["AUTOFIX_TLS_VERIFICATION"] },
      }),
    );

    // Case 1: patched branch introduces a brand new finding during rescan
    const resNewFinding = await runDeterministicAutofixPr({
      userId: "user-1",
      approved: true,
      owner: "acme",
      repo: "app",
      finding,
      octokit,
      prismaClient: prismaMock,
      scanRunner: (_files) => {
        const content = _files[0]!.content ?? "";
        if (content.includes("rejectUnauthorized: true")) {
          return [
            {
              type: "Code Injection",
              severity: "HIGH",
              description: "Introduced eval()",
              fileLocation: "src/http/client.ts",
              lineStart: 2,
              codeSnippet: "eval(x)",
              matchedSignatures: ["SEC_JS_EVAL_USAGE"],
            },
          ];
        }
        return [];
      },
    });

    expect(resNewFinding.ok).toBe(false);
    if (!resNewFinding.ok) {
      expect(resNewFinding.status).toBe(422);
      expect(resNewFinding.branchDeleted).toBe(true);
      expect(resNewFinding.verification?.newFindingsCount).toBe(1);
    }

    // No PR opened and branch deleted
    expect(octokit.rest.pulls.create).not.toHaveBeenCalled();
    expect(octokit.rest.git.deleteRef).toHaveBeenCalledTimes(1);
    expect(prismaMock.remediationPatch.upsert).toHaveBeenCalledWith(
      expect.objectContaining({
        update: expect.objectContaining({ status: "AUTOFIX_FAILED" }),
      }),
    );
    expect(prismaMock.auditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: AUTOFIX_PR_FAILED_ACTION,
          resource: "finding:finding-tls-01",
          decision: "DENY",
        }),
      }),
    );

    // Direct verifyAutofixResolution also blocks when target persists
    const stillPresent = verifyAutofixResolution({
      filePath: "src/http/client.ts",
      originalSource: vulnerableTlsSource,
      patchedSource: vulnerableTlsSource,
      codemodId: AUTOFIX_CODEMOD_IDS.TLS_VERIFICATION,
      targetLine: 2,
    });
    expect(stillPresent.passed).toBe(false);
    expect(stillPresent.targetDisappeared).toBe(false);
  });

  it("cleans up branch on PR creation error and exposes failure state on GET /api/findings/[id]/autofix", async () => {
    const octokit = createMockOctokit(
      { "orig-blob-sha": vulnerableTlsSource },
      JSON.stringify({
        autofix: { enabled: true, enabledRules: ["AUTOFIX_TLS_VERIFICATION"] },
      }),
    );
    octokit.rest.pulls.create.mockRejectedValueOnce(new Error("Branch protection blocked PR"));
    currentRouteOctokit = octokit;

    authMock.mockResolvedValue({ user: { id: "user-1" } });
    prismaMock.finding.findFirst.mockResolvedValue({
      id: "finding-tls-01",
      type: "Insecure Transport",
      cwe: "CWE-295",
      fileLocation: "src/http/client.ts",
      lineStart: 2,
      lineEnd: 2,
      codeSnippet: finding.codeSnippet,
      explanation: null,
      complianceTags: [],
      remediationPatch: { status: "AUTOFIX_FAILED", patchDiff: "...", updatedAt: new Date() },
      scanResult: {
        pullRequest: { repository: { id: "repo-1", fullName: "acme/app" } },
      },
    });

    const postRes = await POST(
      new NextRequest("http://localhost/api/findings/finding-tls-01/autofix", {
        method: "POST",
        body: JSON.stringify({ approved: true }),
      }),
      { params: Promise.resolve({ id: "finding-tls-01" }) },
    );

    expect(postRes.status).toBe(502);
    const postBody = await postRes.json();
    expect(postBody.branchDeleted).toBe(true);
    expect(octokit.rest.git.deleteRef).toHaveBeenCalledTimes(1);

    prismaMock.auditLog.findMany.mockResolvedValueOnce([
      {
        action: AUTOFIX_PR_FAILED_ACTION,
        timestamp: new Date("2026-12-29T12:00:00.000Z"),
        metadata: {
          error: "Autofix failed: Branch protection blocked PR",
          branchDeleted: true,
        },
      },
    ]);

    const getRes = await GET(
      new NextRequest("http://localhost/api/findings/finding-tls-01/autofix"),
      {
        params: Promise.resolve({ id: "finding-tls-01" }),
      },
    );
    expect(getRes.status).toBe(200);
    const getBody = await getRes.json();
    expect(getBody.patchStatus).toBe("AUTOFIX_FAILED");
    expect(getBody.latestEvent.action).toBe(AUTOFIX_PR_FAILED_ACTION);
    expect(getBody.latestEvent.metadata.branchDeleted).toBe(true);
  });
});
