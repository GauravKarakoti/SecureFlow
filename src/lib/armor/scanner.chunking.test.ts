import { describe, it, expect, vi, beforeEach } from "vitest";
import { mockCreate } from "../../../__mocks__/groq-sdk";

import {
  scanner,
  resolveDiffMaxChars,
  resolveDiffChunkMaxChars,
  resolveDiffChunkMaxTokens,
  resolveDiffFileMaxChars,
  resolveScanChunkConcurrency,
  DEFAULT_DIFF_MAX_CHARS,
  DEFAULT_DIFF_CHUNK_MAX_CHARS,
  DEFAULT_DIFF_CHUNK_MAX_TOKENS,
  DEFAULT_DIFF_FILE_MAX_CHARS,
  DEFAULT_SCAN_CHUNK_CONCURRENCY,
  MAX_SCAN_CHUNK_CONCURRENCY,
  dedupeScanFindings,
  estimateTextTokens,
  resetSharedLlmRateLimitBudget,
  SharedLlmRateLimitBudget,
  FatalScanError,
  type FileChange,
} from "./scanner";

describe("Diff chunking & size limits configuration", () => {
  it("resolves default values when environment variables are unset", () => {
    expect(resolveDiffChunkMaxChars(undefined)).toBe(DEFAULT_DIFF_CHUNK_MAX_CHARS);
    expect(resolveDiffFileMaxChars(undefined)).toBe(DEFAULT_DIFF_FILE_MAX_CHARS);
  });

  it("resolves configured values from parameters or env", () => {
    expect(resolveDiffChunkMaxChars("10000")).toBe(10000);
    expect(resolveDiffFileMaxChars("25000")).toBe(25000);
  });

  it("falls back to default on invalid or negative input", () => {
    expect(resolveDiffChunkMaxChars("-50")).toBe(DEFAULT_DIFF_CHUNK_MAX_CHARS);
    expect(resolveDiffChunkMaxChars("abc")).toBe(DEFAULT_DIFF_CHUNK_MAX_CHARS);
    expect(resolveDiffFileMaxChars("0")).toBe(DEFAULT_DIFF_FILE_MAX_CHARS);
  });

  it("rejects values with trailing junk instead of parsing a prefix", () => {
    // parseInt would silently turn these into 50000 and 50.
    expect(resolveDiffFileMaxChars("50000oops")).toBe(DEFAULT_DIFF_FILE_MAX_CHARS);
    expect(resolveDiffChunkMaxChars("50e3junk")).toBe(DEFAULT_DIFF_CHUNK_MAX_CHARS);
  });

  it("still accepts plain integers and trims whitespace", () => {
    expect(resolveDiffFileMaxChars(" 45000 ")).toBe(45000);
    expect(resolveDiffChunkMaxChars("16000")).toBe(16000);
  });

  it("resolves token budget and bounded concurrency configuration", () => {
    expect(resolveDiffChunkMaxTokens(undefined)).toBe(DEFAULT_DIFF_CHUNK_MAX_TOKENS);
    expect(resolveDiffChunkMaxTokens("2000")).toBe(2000);
    expect(resolveDiffChunkMaxTokens("0")).toBe(DEFAULT_DIFF_CHUNK_MAX_TOKENS);

    expect(resolveScanChunkConcurrency(undefined)).toBe(DEFAULT_SCAN_CHUNK_CONCURRENCY);
    expect(resolveScanChunkConcurrency("4")).toBe(4);
    expect(resolveScanChunkConcurrency(5)).toBe(5);
    expect(resolveScanChunkConcurrency(0)).toBe(DEFAULT_SCAN_CHUNK_CONCURRENCY);
    expect(resolveScanChunkConcurrency(-3)).toBe(DEFAULT_SCAN_CHUNK_CONCURRENCY);
    expect(resolveScanChunkConcurrency("99")).toBe(MAX_SCAN_CHUNK_CONCURRENCY);
    expect(resolveScanChunkConcurrency(99)).toBe(MAX_SCAN_CHUNK_CONCURRENCY);
    expect(resolveScanChunkConcurrency("abc")).toBe(DEFAULT_SCAN_CHUNK_CONCURRENCY);
    expect(estimateTextTokens("abcdefgh")).toBe(2);

    expect(resolveDiffMaxChars(undefined)).toBe(DEFAULT_DIFF_MAX_CHARS);
    expect(resolveDiffMaxChars("120000")).toBe(120000);
    expect(resolveDiffMaxChars(75000)).toBe(75000);
    expect(resolveDiffMaxChars("-1")).toBe(DEFAULT_DIFF_MAX_CHARS);
    expect(resolveDiffMaxChars("invalid")).toBe(DEFAULT_DIFF_MAX_CHARS);
  });
});

describe("scanner.scanPullRequest chunking and skipped files", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.unstubAllEnvs();
    resetSharedLlmRateLimitBudget();
    mockCreate.mockResolvedValue({
      choices: [
        {
          message: {
            content: JSON.stringify({ findings: [] }),
          },
        },
      ],
    });
  });

  it("scans small diffs without chunk overflow or skipped files", async () => {
    const files: FileChange[] = [
      {
        filename: "src/a.ts",
        patch: "@@ -0,0 +1,5 @@\n+const x = 1;\n+const y = 2;",
      },
      {
        filename: "src/b.ts",
        patch: "@@ -0,0 +1,5 @@\n+const z = 3;",
      },
    ];

    const findings = await scanner.scanPullRequest(files);
    expect(findings).toEqual([]);
    expect(scanner.lastSkippedFiles).toEqual([]);
    expect(mockCreate).toHaveBeenCalledTimes(1);
  });

  it("splits large diffs exceeding chunk limit into multiple LLM calls and merges findings", async () => {
    // Each file block with wrapper + [CHANGED] markers is ~730 chars (< 900), so two files (~1460 chars) split into 2 batches.
    vi.stubEnv("DIFF_CHUNK_MAX_CHARS", "900");

    mockCreate
      .mockResolvedValueOnce({
        choices: [
          {
            message: {
              content: JSON.stringify({
                findings: [
                  {
                    type: "Vulnerability",
                    severity: "HIGH",
                    description: "Issue in file 1",
                    fileLocation: "src/file1.ts",
                    codeSnippet: "vulnerable code 1",
                    lineStart: 1,
                    lineEnd: 2,
                  },
                ],
              }),
            },
          },
        ],
      })
      .mockResolvedValueOnce({
        choices: [
          {
            message: {
              content: JSON.stringify({
                findings: [
                  {
                    type: "Vulnerability",
                    severity: "MEDIUM",
                    description: "Issue in file 2",
                    fileLocation: "src/file2.ts",
                    codeSnippet: "vulnerable code 2",
                    lineStart: 1,
                    lineEnd: 2,
                  },
                ],
              }),
            },
          },
        ],
      });

    // Each patch has ~350 characters of added lines, exceeding 500 chars when combined
    const patchContent = "+console.log('padding to increase diff length');\n".repeat(10);
    const files: FileChange[] = [
      {
        filename: "src/file1.ts",
        patch: `@@ -0,0 +1,10 @@\n${patchContent}`,
      },
      {
        filename: "src/file2.ts",
        patch: `@@ -0,0 +1,10 @@\n${patchContent}`,
      },
    ];

    const findings = await scanner.scanPullRequest(files);
    expect(mockCreate).toHaveBeenCalledTimes(2);
    expect(findings).toHaveLength(2);
    expect(findings.map((f) => f.fileLocation)).toEqual(["src/file1.ts", "src/file2.ts"]);
    expect(scanner.lastSkippedFiles).toEqual([]);
  });

  it("tracks oversized single files in lastSkippedFiles and does not send them to LLM", async () => {
    // Set max file limit to 200 chars
    vi.stubEnv("DIFF_FILE_MAX_CHARS", "200");

    const hugePatch = "+console.log('overflow');\n".repeat(20); // > 400 chars
    const normalPatch = "+const ok = true;\n";

    const files: FileChange[] = [
      {
        filename: "src/huge.ts",
        patch: `@@ -0,0 +1,20 @@\n${hugePatch}`,
      },
      {
        filename: "src/normal.ts",
        patch: `@@ -0,0 +1,2 @@\n${normalPatch}`,
      },
    ];

    const findings = await scanner.scanPullRequest(files);
    expect(findings).toEqual([]);
    expect(scanner.lastSkippedFiles).toEqual([{ filename: "src/huge.ts", reason: "oversized" }]);
    expect(mockCreate).toHaveBeenCalledTimes(1);
    const promptArg = mockCreate.mock.calls[0][0].messages[1].content;
    expect(promptArg).toContain("src/normal.ts");
    expect(promptArg).not.toContain("src/huge.ts");
  });

  it("splits a single multi-hunk file across multiple chunks under token budget and scans trailing hunks", async () => {
    vi.stubEnv("DIFF_CHUNK_MAX_TOKENS", "180");

    mockCreate.mockImplementation(async (params: any) => {
      const prompt = params.messages[1].content as string;
      if (prompt.includes("const b =")) {
        return {
          choices: [
            {
              message: {
                content: JSON.stringify({
                  findings: [
                    {
                      type: "Vulnerability",
                      severity: "HIGH",
                      description: "Issue in trailing hunk",
                      fileLocation: "src/multi-hunk.ts",
                      codeSnippet: "eval(b)",
                      lineStart: 121,
                      lineEnd: 121,
                    },
                  ],
                }),
              },
            },
          ],
        };
      }
      return { choices: [{ message: { content: JSON.stringify({ findings: [] }) } }] };
    });

    const hunk1Lines = Array.from(
      { length: 12 },
      (_, i) => `+const a${i} = "padding_line_for_hunk_1_${i}";`,
    ).join("\n");
    const hunk2Lines = [
      ...Array.from({ length: 10 }, (_, i) => `+const pad${i} = "padding_line_hunk_2_${i}";`),
      "+const b = eval(userInput);",
    ].join("\n");

    const files: FileChange[] = [
      {
        filename: "src/multi-hunk.ts",
        patch: `@@ -1,0 +1,12 @@\n${hunk1Lines}\n@@ -110,0 +111,11 @@\n${hunk2Lines}`,
      },
    ];

    const findings = await scanner.scanPullRequest(files);
    expect(mockCreate.mock.calls.length).toBeGreaterThanOrEqual(2);
    expect(findings).toHaveLength(1);
    expect(findings[0].fileLocation).toBe("src/multi-hunk.ts");
    expect(findings[0].lineStart).toBe(121);
    expect(scanner.lastSkippedFiles).toEqual([]);
  });

  it("splits an oversized single hunk into overlapping windows and deduplicates identical findings", async () => {
    vi.stubEnv("DIFF_CHUNK_MAX_TOKENS", "200");

    const sharedFinding = {
      type: "Vulnerability",
      severity: "HIGH",
      description: "SQL injection in query builder",
      fileLocation: "src/giant-hunk.ts",
      codeSnippet: 'db.query("SELECT * FROM users WHERE id=" + id);',
      lineStart: 10,
      lineEnd: 10,
    };

    mockCreate.mockResolvedValue({
      choices: [{ message: { content: JSON.stringify({ findings: [sharedFinding] }) } }],
    });

    const addedLines = Array.from({ length: 30 }, (_, idx) =>
      idx === 9
        ? '+db.query("SELECT * FROM users WHERE id=" + id);'
        : `+const v${idx} = "line_${idx}_long_padding_for_token_window_split";`,
    ).join("\n");

    const findings = await scanner.scanPullRequest([
      {
        filename: "src/giant-hunk.ts",
        patch: `@@ -1,0 +1,30 @@\n${addedLines}`,
      },
    ]);

    expect(mockCreate.mock.calls.length).toBeGreaterThanOrEqual(2);
    expect(findings).toHaveLength(1);
    expect(findings[0].lineStart).toBe(10);
  });

  it("scans multiple chunks with bounded concurrency", async () => {
    vi.stubEnv("DIFF_CHUNK_MAX_CHARS", "600");
    vi.stubEnv("SCAN_CHUNK_CONCURRENCY", "2");

    let inFlight = 0;
    let maxObserved = 0;

    mockCreate.mockImplementation(async () => {
      inFlight += 1;
      maxObserved = Math.max(maxObserved, inFlight);
      await new Promise((resolve) => setTimeout(resolve, 25));
      inFlight -= 1;
      return { choices: [{ message: { content: JSON.stringify({ findings: [] }) } }] };
    });

    const patch = "+const line = 'padding_value_to_trigger_chunk_split';\n".repeat(4);
    const files: FileChange[] = Array.from({ length: 5 }, (_, i) => ({
      filename: `src/concurrent-${i}.ts`,
      patch: `@@ -0,0 +1,4 @@\n${patch}`,
    }));

    await scanner.scanPullRequest(files);
    expect(mockCreate).toHaveBeenCalledTimes(5);
    expect(maxObserved).toBe(2);
  });

  it("records failed chunk files in lastSkippedFiles while keeping other chunks' findings", async () => {
    vi.stubEnv("DIFF_CHUNK_MAX_CHARS", "400");
    vi.stubEnv("SCAN_CHUNK_CONCURRENCY", "1");

    mockCreate.mockRejectedValueOnce(new Error("Groq upstream 500")).mockResolvedValueOnce({
      choices: [
        {
          message: {
            content: JSON.stringify({
              findings: [
                {
                  type: "Vulnerability",
                  severity: "CRITICAL",
                  description: "Command execution",
                  fileLocation: "src/ok.ts",
                  codeSnippet: "exec(cmd)",
                  lineStart: 1,
                  lineEnd: 1,
                },
              ],
            }),
          },
        },
      ],
    });

    const patch = "+const paddingLine = 'enough_characters_to_split_batches';\n".repeat(7);
    const findings = await scanner.scanPullRequest([
      { filename: "src/failing.ts", patch: `@@ -0,0 +1,7 @@\n${patch}` },
      {
        filename: "src/ok.ts",
        patch: `@@ -0,0 +1,8 @@\n+exec(cmd)\n${patch}`,
      },
    ]);

    expect(findings).toHaveLength(1);
    expect(findings[0].fileLocation).toBe("src/ok.ts");
    expect(scanner.lastSkippedFiles).toEqual([{ filename: "src/failing.ts", reason: "error" }]);
  });

  it("dedupeScanFindings merges richer metadata from overlapping findings", () => {
    const merged = dedupeScanFindings([
      {
        type: "Vulnerability",
        severity: "MEDIUM",
        confidence: "LOW",
        description: "Unsanitized input",
        fileLocation: "src/a.ts",
        codeSnippet: "eval(x)",
        lineStart: 12,
      },
      {
        type: "Vulnerability",
        severity: "HIGH",
        confidence: "HIGH",
        description: "Code injection via eval(x)",
        fileLocation: "src/a.ts",
        codeSnippet: "eval(x)",
        lineStart: 12,
        remediation: "Avoid eval()",
      },
    ]);
    expect(merged).toHaveLength(1);
    expect(merged[0].severity).toBe("HIGH");
    expect(merged[0].remediation).toBe("Avoid eval()");
  });

  it("merges findings deterministically in input order even when chunks finish out of order (#2735)", async () => {
    vi.stubEnv("DIFF_CHUNK_MAX_CHARS", "500");

    const delaysByFile: Record<string, number> = {
      "src/order-0.ts": 45,
      "src/order-1.ts": 25,
      "src/order-2.ts": 5,
    };

    mockCreate.mockImplementation(async (params: any) => {
      const prompt = params.messages[1].content as string;
      const matched = Object.keys(delaysByFile).find((name) => prompt.includes(name))!;
      await new Promise((resolve) => setTimeout(resolve, delaysByFile[matched]));
      return {
        choices: [
          {
            message: {
              content: JSON.stringify({
                findings: [
                  {
                    type: "Vulnerability",
                    severity: "HIGH",
                    description: `Finding for ${matched}`,
                    fileLocation: matched,
                    codeSnippet: "eval(userInput);",
                    lineStart: 1,
                    lineEnd: 1,
                  },
                ],
              }),
            },
          },
        ],
      };
    });

    const files: FileChange[] = ["src/order-0.ts", "src/order-1.ts", "src/order-2.ts"].map(
      (filename) => ({
        filename,
        patch: `@@ -0,0 +1,4 @@\n+eval(userInput);\n${"+const pad = 'diff_padding_text_chunk_boundary';\n".repeat(4)}`,
      }),
    );

    const findings = await scanner.scanPullRequest(files, [], [], [], "repo-1", undefined, {
      concurrency: 3,
    });

    expect(findings.map((f) => f.fileLocation)).toEqual([
      "src/order-0.ts",
      "src/order-1.ts",
      "src/order-2.ts",
    ]);
  });

  it("slows the whole pool and shares one rate-limit budget across concurrent jobs instead of failing chunks (#2735)", async () => {
    vi.stubEnv("DIFF_CHUNK_MAX_CHARS", "500");

    const sharedBudget = new SharedLlmRateLimitBudget({ initialSpacingMs: 35, maxSpacingMs: 120 });
    let hit429Once = false;
    const callTimestamps: number[] = [];

    mockCreate.mockImplementation(async (params: any) => {
      const prompt = params.messages[1].content as string;
      callTimestamps.push(Date.now());

      if (!hit429Once && prompt.includes("src/job-a-0.ts")) {
        hit429Once = true;
        throw Object.assign(new Error("Rate limit exceeded"), {
          status: 429,
          headers: { "retry-after-ms": "60" },
        });
      }

      const fileMatch = prompt.match(/src\/job-[ab]-\d\.ts/)?.[0] ?? "src/unknown.ts";
      return {
        choices: [
          {
            message: {
              content: JSON.stringify({
                findings: [
                  {
                    type: "Vulnerability",
                    severity: "MEDIUM",
                    description: `Checked ${fileMatch}`,
                    fileLocation: fileMatch,
                    codeSnippet: "runUnsafe();",
                    lineStart: 1,
                    lineEnd: 1,
                  },
                ],
              }),
            },
          },
        ],
      };
    });

    const makeFile = (filename: string): FileChange => ({
      filename,
      patch: `@@ -0,0 +1,4 @@\n+runUnsafe();\n${"+const pad = 'diff_padding_text_chunk_boundary';\n".repeat(4)}`,
    });

    const jobAFiles = [makeFile("src/job-a-0.ts"), makeFile("src/job-a-1.ts")];
    const jobBFiles = [makeFile("src/job-b-0.ts"), makeFile("src/job-b-1.ts")];

    const [jobAFindings, jobBFindings] = await Promise.all([
      scanner.scanPullRequest(jobAFiles, [], [], [], "repo-a", undefined, {
        concurrency: 2,
        rateLimitBudget: sharedBudget,
      }),
      scanner.scanPullRequest(jobBFiles, [], [], [], "repo-b", undefined, {
        concurrency: 2,
        rateLimitBudget: sharedBudget,
      }),
    ]);

    expect(hit429Once).toBe(true);
    expect(sharedBudget.getSnapshot().rateLimitHits).toBe(1);
    expect(jobAFindings.map((f) => f.fileLocation)).toEqual(["src/job-a-0.ts", "src/job-a-1.ts"]);
    expect(jobBFindings.map((f) => f.fileLocation)).toEqual(["src/job-b-0.ts", "src/job-b-1.ts"]);
    expect(scanner.lastSkippedFiles).toEqual([]);
    expect(callTimestamps.length).toBeGreaterThanOrEqual(5);
  });

  it("stops remaining queued chunks early on a fatal LLM error (#2735)", async () => {
    vi.stubEnv("DIFF_CHUNK_MAX_CHARS", "500");

    let callsStarted = 0;
    mockCreate.mockImplementation(async () => {
      callsStarted += 1;
      if (callsStarted === 1) {
        throw new FatalScanError("Invalid API key configured", { status: 401 });
      }
      await new Promise((resolve) => setTimeout(resolve, 40));
      return { choices: [{ message: { content: JSON.stringify({ findings: [] }) } }] };
    });

    const patch = "+const line = 'padding_value_to_trigger_chunk_split';\n".repeat(4);
    const files: FileChange[] = Array.from({ length: 6 }, (_, i) => ({
      filename: `src/fatal-${i}.ts`,
      patch: `@@ -0,0 +1,4 @@\n${patch}`,
    }));

    await expect(
      scanner.scanPullRequest(files, [], [], [], "repo-fatal", undefined, { concurrency: 2 }),
    ).rejects.toThrow("Invalid API key configured");

    // Pool size is 2 over 6 chunks: at most 2 chunks could start before the fatal abort stops the rest.
    expect(callsStarted).toBeLessThanOrEqual(2);
  });

  it("enforces configurable total maxDiffSize across files, skips overflow files, and scans remaining chunks sequentially (#2508)", async () => {
    vi.stubEnv("SCAN_CHUNK_CONCURRENCY", "1");

    mockCreate.mockResolvedValue({
      choices: [
        {
          message: {
            content: JSON.stringify({
              findings: [
                {
                  type: "Vulnerability",
                  severity: "HIGH",
                  description: "SQL injection in first file",
                  fileLocation: "src/first.ts",
                  codeSnippet: "db.raw(input)",
                  lineStart: 1,
                  lineEnd: 1,
                },
              ],
            }),
          },
        },
      ],
    });

    const patch = `+db.raw(input);\n${"+const filler = 'padding_to_exceed_total_pr_max_diff_budget';\n".repeat(4)}`;
    const files: FileChange[] = [
      { filename: "src/first.ts", patch: `@@ -0,0 +1,5 @@\n${patch}` },
      { filename: "src/second.ts", patch: `@@ -0,0 +1,5 @@\n${patch}` },
      { filename: "src/third.ts", patch: `@@ -0,0 +1,5 @@\n${patch}` },
    ];

    // Enough budget for first file (~280 chars rendered), not second or third
    const findings = await scanner.scanPullRequest(files, [], [], [], "repo-limit", undefined, {
      maxDiffChars: 350,
      maxChunkChars: 900,
      concurrency: 1,
    });

    expect(mockCreate).toHaveBeenCalledTimes(1);
    expect(findings).toHaveLength(1);
    expect(findings[0].fileLocation).toBe("src/first.ts");
    expect(scanner.lastSkippedFiles).toEqual([
      { filename: "src/second.ts", reason: "max_diff_exceeded" },
      { filename: "src/third.ts", reason: "max_diff_exceeded" },
    ]);
  });
});
