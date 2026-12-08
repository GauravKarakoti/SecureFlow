import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  extractSuggestedReplacement,
  formatSuggestionBlock,
  formatInlineCommentBody,
  resolveAnchorLine,
  resolveAnchorRange,
  buildInlineReviewComments,
  postSuggestedChangesReview,
  containsSecretValues,
  isAmbiguousFix,
  isMultiFileFix,
  isMultiHunkFix,
  isDuplicateInlineComment,
  SECUREFLOW_INLINE_COMMENT_MARKER,
  getInlineFindingMarker,
} from "./suggested-changes";
import { parseSecureFlowConfig, resolveSuggestionsConfig } from "@/lib/scanner/gate-config";
import type { ScanFinding } from "@/lib/armor/scanner";
import type { EnrichedScanFinding } from "@/lib/scanner/scan-persistence";

describe("GitHub Suggested Changes (#2005)", () => {
  describe("Candidate Replacement Extraction", () => {
    it("extracts clean code from explicit ```suggestion blocks", () => {
      const finding: ScanFinding = {
        type: "Vulnerability",
        severity: "HIGH",
        description: "SQL Injection",
        fileLocation: "src/db.ts",
        lineStart: 10,
        codeSnippet: "db.query(`SELECT * FROM users WHERE id = ${id}`);",
        remediation:
          "Use parameterized queries:\n```suggestion\ndb.query('SELECT * FROM users WHERE id = $1', [id]);\n```",
      };

      const replacement = extractSuggestedReplacement(finding);
      expect(replacement).toBe("db.query('SELECT * FROM users WHERE id = $1', [id]);");
    });

    it("extracts clean code from standard fenced code blocks", () => {
      const finding: ScanFinding = {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Hardcoded timeout",
        fileLocation: "src/client.ts",
        lineStart: 15,
        codeSnippet: "timeout: 1000",
        remediation: "Configure standard timeout:\n```typescript\ntimeout: DEFAULT_TIMEOUT_MS\n```",
      };

      const replacement = extractSuggestedReplacement(finding);
      expect(replacement).toBe("timeout: DEFAULT_TIMEOUT_MS");
    });

    it("extracts clean single-line code directly when no code block is used", () => {
      const finding: ScanFinding = {
        type: "Misconfig",
        severity: "HIGH",
        description: "Running as root",
        fileLocation: "Dockerfile",
        lineStart: 5,
        codeSnippet: "USER root",
        remediation: "USER 10001:10001",
      };

      const replacement = extractSuggestedReplacement(finding);
      expect(replacement).toBe("USER 10001:10001");
    });

    it("skips multi-line replacements exceeding the 5-line limit", () => {
      const longFix = Array.from({ length: 8 }, (_, i) => `line_${i + 1}();`).join("\n");
      const finding: ScanFinding = {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Large refactor",
        fileLocation: "src/refactor.ts",
        lineStart: 1,
        codeSnippet: "bad()",
        remediation: `\`\`\`typescript\n${longFix}\n\`\`\``,
      };

      expect(extractSuggestedReplacement(finding)).toBeNull();
    });

    it("skips ambiguous fixes (containing either/or, depending on, could also, etc.)", () => {
      expect(isAmbiguousFix("You could also use Redis, depending on your architecture.")).toBe(
        true,
      );
      expect(isAmbiguousFix("Consider either AES-GCM or ChaCha20-Poly1305.")).toBe(true);
      expect(isAmbiguousFix("For example, try rotating the key.")).toBe(true);
      expect(isAmbiguousFix("const clean = sanitize(input);")).toBe(false);

      const finding: ScanFinding = {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Insecure hashing",
        fileLocation: "src/auth.ts",
        lineStart: 20,
        codeSnippet: "crypto.createHash('md5')",
        remediation:
          "Depending on your requirements, consider using either SHA-256 or bcrypt:\n```js\ncrypto.createHash('sha256')\n```",
      };

      expect(extractSuggestedReplacement(finding)).toBeNull();
    });

    it("skips multi-file fixes", () => {
      expect(isMultiFileFix("Update auth.ts and also in config.json")).toBe(true);
      expect(isMultiFileFix("Modify both files across multiple files")).toBe(true);
      expect(isMultiFileFix("const a = 1;")).toBe(false);

      const finding: ScanFinding = {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Config mismatch",
        fileLocation: "src/auth.ts",
        lineStart: 12,
        codeSnippet: "loadConfig()",
        remediation:
          "Update `src/auth.ts` and also in `config.json`:\n```js\nloadConfig('auth')\n```",
      };

      expect(extractSuggestedReplacement(finding)).toBeNull();
    });

    it("never includes secret values or generates suggestions for Secret findings", () => {
      const secretFinding: ScanFinding = {
        type: "Secret",
        severity: "CRITICAL",
        description: "API key leaked",
        fileLocation: "src/keys.ts",
        lineStart: 3,
        codeSnippet: 'const key = "sk-12345678901234567890123456789012";',
        remediation: 'const key = "sk-NEWKEY12345678901234567890123456";',
      };

      expect(extractSuggestedReplacement(secretFinding)).toBeNull();

      const findingWithRedaction: ScanFinding = {
        type: "Misconfig",
        severity: "HIGH",
        description: "Token leaked",
        fileLocation: "src/api.ts",
        lineStart: 10,
        codeSnippet: 'const token = "foo";',
        remediation: 'const token = "ghp_1234[REDACTED]";',
      };

      expect(containsSecretValues('const token = "ghp_1234[REDACTED]";')).toBe(true);
      expect(extractSuggestedReplacement(findingWithRedaction)).toBeNull();
    });
  });

  describe("Formatting Suggestions", () => {
    it("formats suggested change code fence correctly", () => {
      const block = formatSuggestionBlock("const valid = true;");
      expect(block).toBe("```suggestion\nconst valid = true;\n```");
    });

    it("formats inline comment body including the suggestion block", () => {
      const finding: EnrichedScanFinding = {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Direct SQL expansion",
        fileLocation: "src/db.ts",
        lineStart: 10,
        codeSnippet: "query()",
        explanation: "SQL query uses direct string interpolation.",
        remediation: "Use parameterized queries.",
      };

      const body = formatInlineCommentBody(finding, "db.query('SELECT 1');");
      expect(body).toContain("**🟠 HIGH · Vulnerability**");
      expect(body).toContain("SQL query uses direct string interpolation.");
      expect(body).toContain("```suggestion\ndb.query('SELECT 1');\n```");
      expect(body).toContain(
        "<details>\n<summary><b>🛠️ View Remediation Suggestions</b></summary>",
      );
    });
  });

  describe("Diff Boundary Verification", () => {
    it("resolves anchor line when the finding line is inside the diff", () => {
      const finding: ScanFinding = {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Issue",
        fileLocation: "src/app.ts",
        lineStart: 15,
        codeSnippet: "bad()",
      };
      const commentable = new Set([10, 15, 20]);
      expect(resolveAnchorLine(finding, commentable)).toBe(15);
    });

    it("returns null when the finding line is outside the diff", () => {
      const finding: ScanFinding = {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Issue",
        fileLocation: "src/app.ts",
        lineStart: 99,
        codeSnippet: "bad()",
      };
      const commentable = new Set([10, 15, 20]);
      expect(resolveAnchorLine(finding, commentable)).toBeNull();
    });
  });

  describe("Opt-in and Per-PR Limits", () => {
    const commentableMap = new Map<string, Set<number>>([
      ["src/app.ts", new Set([10, 20, 30, 40])],
    ]);

    const findings: EnrichedScanFinding[] = [
      {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Issue 1",
        fileLocation: "src/app.ts",
        lineStart: 10,
        codeSnippet: "bad1()",
        remediation: "```suggestion\nfixed1()\n```",
      },
      {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Issue 2",
        fileLocation: "src/app.ts",
        lineStart: 20,
        codeSnippet: "bad2()",
        remediation: "```suggestion\nfixed2()\n```",
      },
      {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Issue 3",
        fileLocation: "src/app.ts",
        lineStart: 30,
        codeSnippet: "bad3()",
        remediation: "```suggestion\nfixed3()\n```",
      },
      {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Issue 4 (outside diff)",
        fileLocation: "src/app.ts",
        lineStart: 999, // outside diff
        codeSnippet: "bad4()",
        remediation: "```suggestion\nfixed4()\n```",
      },
    ];

    it("is disabled by default (opt-in)", () => {
      const defaultConfig = resolveSuggestionsConfig(undefined);
      expect(defaultConfig.enabled).toBe(false);

      const result = buildInlineReviewComments(findings, commentableMap, {
        suggestionsConfig: defaultConfig,
      });

      // Inline comments are posted, but NONE have the ```suggestion block
      expect(result.suggestionsAppliedCount).toBe(0);
      result.inlineComments.forEach((c) => {
        expect(c.body).not.toContain("```suggestion");
      });
    });

    it("enforces the per-PR limit when enabled", () => {
      const config = { enabled: true, maxSuggestions: 2 };
      const result = buildInlineReviewComments(findings, commentableMap, {
        suggestionsConfig: config,
      });

      // Limit of 2 must be strictly respected
      expect(result.suggestionsAppliedCount).toBe(2);

      const commentsWithSuggestions = result.inlineComments.filter((c) =>
        c.body.includes("```suggestion"),
      );
      expect(commentsWithSuggestions.length).toBe(2);

      // Third comment is inside diff but limit was reached -> no suggestion block
      const thirdComment = result.inlineComments.find((c) => c.line === 30);
      expect(thirdComment?.body).not.toContain("```suggestion");

      // Finding on line 999 is outside diff -> in summaryFindings, not inlineComments
      expect(result.summaryFindings.length).toBe(1);
      expect(result.summaryFindings[0].lineStart).toBe(999);
    });

    it("parses suggestions config from .secureflow.json", () => {
      const configJson = JSON.stringify({
        suggestions: {
          enabled: true,
          limit: 3,
        },
      });

      const parsedGate = parseSecureFlowConfig(configJson);
      const suggestions = resolveSuggestionsConfig(parsedGate);
      expect(suggestions.enabled).toBe(true);
      expect(suggestions.maxSuggestions).toBe(3);
    });
  });

  describe("Mocked GitHub Client Integration (postSuggestedChangesReview)", () => {
    let mockCreateReview: ReturnType<typeof vi.fn>;
    let mockListReviewComments: ReturnType<typeof vi.fn>;
    let mockOctokit: any;

    beforeEach(() => {
      mockCreateReview = vi.fn().mockResolvedValue({
        data: { id: 12345, html_url: "https://github.com/org/repo/pull/1#pullrequestreview-12345" },
      });
      mockListReviewComments = vi.fn().mockResolvedValue({
        data: [],
      });
      mockOctokit = {
        rest: {
          pulls: {
            createReview: mockCreateReview,
            listReviewComments: mockListReviewComments,
          },
        },
      };
    });

    it("posts inline review comments on the exact diff lines with suggestions", async () => {
      const comments = [
        {
          path: "src/server.ts",
          line: 42,
          body: "**🔴 HIGH · Vulnerability**\n\n```suggestion\napp.use(helmet());\n```",
        },
      ];

      const res = await postSuggestedChangesReview(mockOctokit, {
        owner: "acme",
        repo: "api",
        pullNumber: 7,
        commitId: "sha-123456",
        comments,
      });

      expect(res.success).toBe(true);
      expect(res.reviewId).toBe(12345);
      expect(mockCreateReview).toHaveBeenCalledTimes(1);
      expect(mockCreateReview).toHaveBeenCalledWith({
        owner: "acme",
        repo: "api",
        pull_number: 7,
        commit_id: "sha-123456",
        event: "COMMENT",
        body: expect.any(String),
        comments: [
          {
            path: "src/server.ts",
            line: 42,
            body: expect.stringContaining("```suggestion\napp.use(helmet());\n```"),
          },
        ],
      });
    });

    it("skips review creation when all comments are duplicates on workflow re-run", async () => {
      const existing = [
        {
          id: 991,
          path: "src/server.ts",
          line: 42,
          body: `**🔴 HIGH · SQL Injection**\n\n<!-- secureflow-inline-finding: fp-sql-1 -->\n<!-- secureflow-inline-comment -->`,
        },
      ];
      mockListReviewComments.mockResolvedValue({ data: existing });

      const comments = [
        {
          path: "src/server.ts",
          line: 42,
          body: `**🔴 HIGH · SQL Injection**\n\n<!-- secureflow-inline-comment -->\n<!-- secureflow-inline-finding: fp-sql-1 -->\n\n**Explanation:**\nBad query`,
        },
      ];

      const res = await postSuggestedChangesReview(mockOctokit, {
        owner: "acme",
        repo: "api",
        pullNumber: 7,
        comments,
      });

      expect(res.success).toBe(true);
      expect(res.postedCount).toBe(0);
      expect(res.skippedDuplicates).toBe(1);
      expect(mockCreateReview).not.toHaveBeenCalled();
    });

    it("posts only non-duplicate comments when re-running on mixed findings", async () => {
      const existing = [
        {
          id: 991,
          path: "src/server.ts",
          line: 42,
          body: `**🔴 HIGH · SQL Injection**\n\n<!-- secureflow-inline-finding: fp-sql-1 -->`,
        },
      ];
      mockListReviewComments.mockResolvedValue({ data: existing });

      const comments = [
        {
          path: "src/server.ts",
          line: 42,
          body: `<!-- secureflow-inline-finding: fp-sql-1 -->\nDuplicate finding`,
        },
        {
          path: "src/auth.ts",
          line: 15,
          body: `<!-- secureflow-inline-finding: fp-auth-2 -->\nNew finding`,
        },
      ];

      const res = await postSuggestedChangesReview(mockOctokit, {
        owner: "acme",
        repo: "api",
        pullNumber: 7,
        comments,
      });

      expect(res.success).toBe(true);
      expect(res.postedCount).toBe(1);
      expect(res.skippedDuplicates).toBe(1);
      expect(mockCreateReview).toHaveBeenCalledTimes(1);
      expect(mockCreateReview.mock.calls[0][0].comments).toHaveLength(1);
      expect(mockCreateReview.mock.calls[0][0].comments[0].path).toBe("src/auth.ts");
    });

    it("handles GitHub API rejection gracefully without throwing", async () => {
      mockCreateReview.mockRejectedValue(new Error("Validation failed: line is not part of diff"));

      const res = await postSuggestedChangesReview(mockOctokit, {
        owner: "acme",
        repo: "api",
        pullNumber: 7,
        comments: [{ path: "src/bad.ts", line: 99, body: "test" }],
      });

      expect(res.success).toBe(false);
      expect(res.error).toContain("Validation failed");
    });
  });

  describe("PR Inline Review Comments - Acceptance Criteria", () => {
    const commentableMap = new Map<string, Set<number>>([
      ["src/app.ts", new Set([10, 20, 30, 40, 50, 60])],
    ]);

    it("posts review comments on the exact line for CRITICAL and HIGH findings inside the diff", () => {
      const findings: EnrichedScanFinding[] = [
        {
          type: "Vulnerability",
          severity: "CRITICAL",
          description: "RCE vulnerability",
          fileLocation: "src/app.ts",
          lineStart: 10,
          codeSnippet: "eval(input)",
        },
        {
          type: "Vulnerability",
          severity: "HIGH",
          description: "SQL injection",
          fileLocation: "src/app.ts",
          lineStart: 20,
          codeSnippet: "db.query()",
        },
        {
          type: "CodeStyle",
          severity: "MEDIUM",
          description: "Medium issue",
          fileLocation: "src/app.ts",
          lineStart: 30,
          codeSnippet: "unusedVar = 1",
        },
        {
          type: "Info",
          severity: "LOW",
          description: "Low issue",
          fileLocation: "src/app.ts",
          lineStart: 40,
          codeSnippet: "console.log()",
        },
      ];

      const result = buildInlineReviewComments(findings, commentableMap);

      // Only CRITICAL and HIGH produce inline comments
      expect(result.inlineComments).toHaveLength(2);
      expect(result.inlineComments[0].line).toBe(10);
      expect(result.inlineComments[1].line).toBe(20);

      // MEDIUM and LOW fall back to summary findings
      expect(result.summaryFindings).toHaveLength(2);
      expect(result.summaryFindings.map((f) => f.severity)).toEqual(["MEDIUM", "LOW"]);
    });

    it("includes title, a short explanation and the suggested fix in comment body", () => {
      const finding: EnrichedScanFinding = {
        type: "Vulnerability",
        severity: "CRITICAL",
        title: "Unvalidated Open Redirect",
        description: "User input flows directly to res.redirect() without validation.",
        explanation: "An attacker could supply an external malicious URL leading to phishing.",
        remediation: "Validate destination against allowed domain whitelist.",
        fileLocation: "src/app.ts",
        lineStart: 10,
        codeSnippet: "res.redirect(req.query.url)",
      } as any;

      const body = formatInlineCommentBody(finding, "res.redirect(safeUrl(req.query.url))");

      // Title with badge
      expect(body).toContain("**🔴 CRITICAL · Unvalidated Open Redirect**");

      // Short explanation
      expect(body).toContain("**Explanation:**");
      expect(body).toContain(
        "An attacker could supply an external malicious URL leading to phishing.",
      );

      // Suggested fix
      expect(body).toContain("**Suggested Fix:**");
      expect(body).toContain("```suggestion\nres.redirect(safeUrl(req.query.url))\n```");

      // Hidden marker for duplicate detection
      expect(body).toContain("<!-- secureflow-inline-finding:");
      expect(body).toContain("<!-- secureflow-inline-comment -->");
    });

    it("caps the number of inline comments through a configurable limit and falls back to summary for the rest", () => {
      const sixFindings: EnrichedScanFinding[] = [10, 20, 30, 40, 50, 60].map((line, idx) => ({
        type: "Vulnerability",
        severity: "HIGH",
        description: `High finding ${idx + 1}`,
        fileLocation: "src/app.ts",
        lineStart: line,
        codeSnippet: `danger${idx}()`,
      }));

      // Cap at 3 inline comments
      const result = buildInlineReviewComments(sixFindings, commentableMap, {
        maxInlineComments: 3,
      });

      expect(result.inlineComments).toHaveLength(3);
      expect(result.summaryFindings).toHaveLength(3);
      expect(result.inlineComments.map((c) => c.line)).toEqual([10, 20, 30]);
      expect(result.summaryFindings.map((f) => f.lineStart)).toEqual([40, 50, 60]);
    });

    it("never produces inline comments for findings outside the diff", () => {
      const outsideDiffFindings: EnrichedScanFinding[] = [
        {
          type: "Vulnerability",
          severity: "CRITICAL",
          description: "Critical bug outside diff",
          fileLocation: "src/app.ts",
          lineStart: 999, // outside diff
          codeSnippet: "crash()",
        },
        {
          type: "Vulnerability",
          severity: "HIGH",
          description: "High bug outside diff",
          fileLocation: "src/other.ts", // not in commentableMap
          lineStart: 10,
          codeSnippet: "crash2()",
        },
      ];

      const result = buildInlineReviewComments(outsideDiffFindings, commentableMap);

      expect(result.inlineComments).toHaveLength(0);
      expect(result.summaryFindings).toHaveLength(2);
    });

    it("avoids posting duplicates when re-running the workflow with existing comments", () => {
      const finding: EnrichedScanFinding = {
        type: "Vulnerability",
        severity: "CRITICAL",
        description: "Known issue",
        fileLocation: "src/app.ts",
        lineStart: 10,
        codeSnippet: "danger()",
        fingerprint: "known-fp-10",
      } as any;

      const existingComments = [
        {
          path: "src/app.ts",
          line: 10,
          body: `**🔴 CRITICAL · Known issue**\n\n<!-- secureflow-inline-comment -->\n<!-- secureflow-inline-finding: known-fp-10 -->`,
        },
      ];

      const result = buildInlineReviewComments([finding], commentableMap, {
        existingComments,
      });

      expect(result.inlineComments).toHaveLength(0);
      expect(result.skippedDuplicatesCount).toBe(1);
    });

    it("posts multi-line in-diff fixes with start_line/line and batches into a single Octokit review (#2363)", async () => {
      const rangeCommentableMap = new Map<string, Set<number>>([
        ["src/db.ts", new Set([10, 11, 12, 13])],
        ["src/middleware.ts", new Set([20, 21])],
      ]);

      const mixedFindings: EnrichedScanFinding[] = [
        {
          type: "Vulnerability",
          severity: "HIGH",
          title: "Parameterized Query",
          description: "Unsanitized SQL query",
          fileLocation: "src/db.ts",
          lineStart: 10,
          lineEnd: 12,
          codeSnippet: "const q = `SELECT * FROM users WHERE id = ${id}`;",
          remediation:
            "```ts\nconst q = 'SELECT * FROM users WHERE id = $1';\nconst rows = await db.query(q, [id]);\n```",
          fingerprint: "fp-range-in-diff",
        } as any,
        {
          type: "Misconfig",
          severity: "MEDIUM",
          title: "Missing Helmet Header",
          description: "Medium severity with concrete single-file fix inside diff",
          fileLocation: "src/middleware.ts",
          lineStart: 20,
          codeSnippet: "app.use(router)",
          remediation: "```suggestion\napp.use(helmet());\n```",
          fingerprint: "fp-medium-in-diff",
        } as any,
        {
          type: "Vulnerability",
          severity: "CRITICAL",
          title: "Partially Out-Of-Diff Range",
          description: "Spans lines 13-15 where 14-15 are outside diff",
          fileLocation: "src/db.ts",
          lineStart: 13,
          lineEnd: 15,
          codeSnippet: "danger()",
          remediation: "```suggestion\nsafe()\n```",
          fingerprint: "fp-range-out-diff",
        } as any,
      ];

      expect(resolveAnchorRange(mixedFindings[0], rangeCommentableMap.get("src/db.ts"))).toEqual({
        startLine: 10,
        endLine: 12,
      });
      expect(resolveAnchorRange(mixedFindings[2], rangeCommentableMap.get("src/db.ts"))).toBeNull();

      const built = buildInlineReviewComments(mixedFindings, rangeCommentableMap, {
        suggestionsConfig: { enabled: true, maxSuggestions: 5, maxInlineComments: 5 },
      });

      expect(built.suggestionsAppliedCount).toBe(2);
      expect(built.inlineComments).toHaveLength(2);
      expect(built.summaryFindings).toHaveLength(1);
      expect(built.summaryFindings[0]).toMatchObject({ fingerprint: "fp-range-out-diff" });

      const mockCreateReview = vi.fn().mockResolvedValue({ data: { id: 777 } });
      const mockListReviewComments = vi.fn().mockResolvedValue({ data: [] });
      const mockOctokit = {
        rest: {
          pulls: {
            createReview: mockCreateReview,
            listReviewComments: mockListReviewComments,
          },
        },
      };

      const reviewRes = await postSuggestedChangesReview(mockOctokit, {
        owner: "acme",
        repo: "app",
        pullNumber: 42,
        commitId: "head-sha",
        comments: built.inlineComments,
      });

      expect(reviewRes.success).toBe(true);
      expect(reviewRes.postedCount).toBe(2);
      // All in-diff comments batched into ONE review call
      expect(mockCreateReview).toHaveBeenCalledTimes(1);
      expect(mockCreateReview.mock.calls[0][0].comments).toEqual([
        expect.objectContaining({
          path: "src/db.ts",
          start_line: 10,
          line: 12,
          start_side: "RIGHT",
          side: "RIGHT",
          body: expect.stringContaining(
            "```suggestion\nconst q = 'SELECT * FROM users WHERE id = $1';",
          ),
        }),
        expect.objectContaining({
          path: "src/middleware.ts",
          line: 20,
          body: expect.stringContaining("```suggestion\napp.use(helmet());\n```"),
        }),
      ]);
    });

    it("deduplicates across paginated existing review comments on re-scan (#2363)", async () => {
      const fillerComments = Array.from({ length: 100 }, (_, i) => ({
        id: i + 1,
        path: "other.ts",
        line: i + 1,
        body: `unrelated comment ${i}`,
      }));
      const mockListReviewComments = vi
        .fn()
        .mockResolvedValueOnce({ data: fillerComments })
        .mockResolvedValueOnce({
          data: [
            {
              id: 999,
              path: "src/db.ts",
              line: 12,
              body: `**🟠 HIGH · Sql** \n\n<!-- secureflow-inline-comment -->\n<!-- secureflow-inline-finding: fp-range-in-diff -->`,
            },
          ],
        });
      const mockCreateReview = vi.fn();
      const mockOctokit = {
        rest: {
          pulls: {
            createReview: mockCreateReview,
            listReviewComments: mockListReviewComments,
          },
        },
      };

      const res = await postSuggestedChangesReview(mockOctokit, {
        owner: "acme",
        repo: "app",
        pullNumber: 42,
        comments: [
          {
            path: "src/db.ts",
            start_line: 10,
            line: 12,
            start_side: "RIGHT",
            side: "RIGHT",
            body: `<!-- secureflow-inline-comment -->\n<!-- secureflow-inline-finding: fp-range-in-diff -->\n\n\`\`\`suggestion\nsafe()\n\`\`\``,
          },
        ],
      });

      expect(mockListReviewComments).toHaveBeenCalledTimes(2);
      expect(res.success).toBe(true);
      expect(res.postedCount).toBe(0);
      expect(res.skippedDuplicates).toBe(1);
      expect(mockCreateReview).not.toHaveBeenCalled();
    });

    it("falls back cleanly when Pull Requests: write permission is unavailable", async () => {
      const readOnlyOctokit = { rest: { pulls: {} } };
      const res = await postSuggestedChangesReview(readOnlyOctokit, {
        owner: "acme",
        repo: "app",
        pullNumber: 42,
        comments: [{ path: "src/app.ts", line: 10, body: "```suggestion\nsafe()\n```" }],
      });

      expect(res.success).toBe(false);
      expect(res.error).toContain("Pull Requests: write");
    });

    it("posts ```suggestion block for a valid single-hunk diff fix and falls back cleanly for multi-hunk fixes (#2510)", () => {
      const linesByFile = new Map<string, Set<number>>([["src/db.ts", new Set([10, 11, 20, 21])]]);

      const singleHunkFinding: EnrichedScanFinding = {
        type: "Vulnerability",
        severity: "CRITICAL",
        description: "SQL injection",
        fileLocation: "src/db.ts",
        lineStart: 10,
        lineEnd: 10,
        codeSnippet: "db.query(sql)",
        remediation:
          "@@ -10,1 +10,1 @@\n-db.query(sql)\n+db.query('SELECT * FROM users WHERE id = $1', [id])",
        fingerprint: "fp-single-hunk",
      } as any;

      const multiHunkFinding: EnrichedScanFinding = {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Unsanitized input across two sections",
        fileLocation: "src/db.ts",
        lineStart: 20,
        lineEnd: 20,
        codeSnippet: "raw(input)",
        remediation:
          "```diff\n@@ -20,1 +20,1 @@\n-raw(input)\n+safe(input)\n@@ -45,1 +45,1 @@\n-other(input)\n+safeOther(input)\n```",
        fingerprint: "fp-multi-hunk",
      } as any;

      expect(isMultiHunkFix(multiHunkFinding.remediation || "", multiHunkFinding)).toBe(true);
      expect(isMultiHunkFix(singleHunkFinding.remediation || "", singleHunkFinding)).toBe(false);

      const built = buildInlineReviewComments([singleHunkFinding, multiHunkFinding], linesByFile, {
        suggestionsConfig: { enabled: true, maxSuggestions: 5, maxInlineComments: 5 },
      });

      expect(built.suggestionsAppliedCount).toBe(1);
      expect(built.inlineComments).toHaveLength(2);
      expect(built.inlineComments[0].hasSuggestion).toBe(true);
      expect(built.inlineComments[0].body).toContain(
        "```suggestion\ndb.query('SELECT * FROM users WHERE id = $1', [id])\n```",
      );

      // Multi-hunk fallback keeps regular text formatting without ```suggestion
      expect(built.inlineComments[1].hasSuggestion).toBe(false);
      expect(built.inlineComments[1].body).not.toContain("```suggestion");
      expect(built.inlineComments[1].body).toContain("**Suggested Fix:**");
    });

    it("never suggests redacted markers or secret values from the diff (#2510)", () => {
      expect(containsSecretValues('const token = "[REDACTED_BY_THE_PROFESSOR]";')).toBe(true);

      const redactedCandidateFinding: ScanFinding = {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Hardcoded credential leak",
        fileLocation: "src/auth.ts",
        lineStart: 10,
        codeSnippet: "const k = 'ghp_xxx'",
        remediation: "```ts\nconst apiKey = '[REDACTED_BY_THE_PROFESSOR]';\n```",
      };
      expect(extractSuggestedReplacement(redactedCandidateFinding)).toBeNull();
    });

    it("sanitizes @mentions, raw HTML, and non-https links in inline comment narratives and remediations (#2587)", () => {
      const finding: EnrichedScanFinding = {
        type: "XSS @attacker",
        severity: "HIGH",
        description: "Fallback description",
        fileLocation: "src/view.tsx",
        lineStart: 12,
        codeSnippet: "el.innerHTML = input;",
        explanation:
          "Mentions @alice and @org/appsec with <script>alert(1)</script> and [evil](javascript:alert(1)).",
        remediation:
          "- Use `textContent` instead of `innerHTML`\n- Check [MDN](https://developer.mozilla.org/) (not http://bad.example.com or @bob)",
      };

      const body = formatInlineCommentBody(finding, null);
      expect(body).not.toContain("@attacker");
      expect(body).not.toContain("@alice");
      expect(body).not.toContain("@org/appsec");
      expect(body).not.toContain("@bob");
      expect(body).not.toMatch(/<script/i);
      expect(body).not.toMatch(/javascript:/i);
      expect(body).not.toContain("http://bad.example.com");
      expect(body).toContain("- Use `textContent` instead of `innerHTML`");
      expect(body).toContain("[MDN](https://developer.mozilla.org/)");
    });
  });
});
