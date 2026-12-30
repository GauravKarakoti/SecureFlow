import { describe, it, expect, vi } from "vitest";
import {
  postScanCheckRun,
  postScanErrorCheckRun,
  postScanCancelledCheckRun,
  postScanSkippedCheckRun,
  postQueuedCheckRun,
  postInProgressCheckRun,
  postScanTimeoutCheckRun,
  createCheckRunStageTracker,
  isTimeoutCheckRunError,
  SCAN_CHECK_NAME,
  mapSeverityToAnnotationLevel,
  findingToAnnotation,
  buildCheckAnnotations,
  buildScanCheckRunOutput,
  buildCheckRunDetailsUrl,
  resolveDashboardBaseUrl,
  appendCheckRunDetailsFooter,
  ANNOTATION_BATCH_SIZE,
} from "./check-run";

const mk = (checkRunId: number = 101) => ({
  rest: {
    checks: {
      create: vi.fn().mockResolvedValue({ data: { id: checkRunId } }),
      update: vi.fn().mockResolvedValue({ data: { id: checkRunId } }),
    },
  },
});

const base = { owner: "o", repo: "r", headSha: "abc", findingsCount: 1, fileCount: 2 };

describe("Check conclusion logic (unchanged)", () => {
  it("fails the check on BLOCKED", async () => {
    const o = mk();
    await postScanCheckRun(o, { ...base, decision: "BLOCKED" });
    expect(o.rest.checks.create).toHaveBeenCalledWith(
      expect.objectContaining({ name: SCAN_CHECK_NAME, conclusion: "failure" }),
    );
  });

  it("succeeds on PASS", async () => {
    const o = mk();
    await postScanCheckRun(o, { ...base, decision: "PASS" });
    expect(o.rest.checks.create.mock.calls[0][0].conclusion).toBe("success");
  });

  it("is action_required on REVIEW REQUIRED", async () => {
    const o = mk();
    await postScanCheckRun(o, { ...base, decision: "REVIEW REQUIRED" });
    expect(o.rest.checks.create.mock.calls[0][0].conclusion).toBe("action_required");
  });

  it("appends the coverage notice to the summary", async () => {
    const o = mk();
    await postScanCheckRun(o, { ...base, decision: "PASS", notice: "Scan truncated" });
    expect(o.rest.checks.create.mock.calls[0][0].output.summary).toContain("Scan truncated");
  });

  it("preserves conclusion logic when findings and annotations are present", async () => {
    const o = mk();
    const findings = [
      {
        fileLocation: "src/index.ts",
        lineStart: 10,
        severity: "CRITICAL",
        description: "Critical bug",
      },
    ];
    await postScanCheckRun(o, { ...base, decision: "BLOCKED", findings });
    expect(o.rest.checks.create.mock.calls[0][0].conclusion).toBe("failure");

    await postScanCheckRun(o, { ...base, decision: "PASS", findings });
    expect(o.rest.checks.create.mock.calls[1][0].conclusion).toBe("success");

    await postScanCheckRun(o, { ...base, decision: "REVIEW REQUIRED", findings });
    expect(o.rest.checks.create.mock.calls[2][0].conclusion).toBe("action_required");
  });

  it("updates an existing check run when checkRunId is passed (#1863)", async () => {
    const o = mk(999);
    await postScanCheckRun(o, { ...base, decision: "PASS", checkRunId: 999 });

    expect(o.rest.checks.create).not.toHaveBeenCalled();
    expect(o.rest.checks.update).toHaveBeenCalledTimes(1);
    expect(o.rest.checks.update).toHaveBeenCalledWith(
      expect.objectContaining({
        owner: "o",
        repo: "r",
        check_run_id: 999,
        name: SCAN_CHECK_NAME,
        status: "completed",
        conclusion: "success",
      }),
    );
  });

  describe("Zero analyzed files handling (PR with no scan targets)", () => {
    it("sets conclusion to neutral and title to 'Nothing to scan' when fileCount is 0", async () => {
      const o = mk();
      await postScanCheckRun(o, { ...base, decision: "PASS", fileCount: 0, findingsCount: 0 });

      expect(o.rest.checks.create).toHaveBeenCalledWith(
        expect.objectContaining({
          name: SCAN_CHECK_NAME,
          status: "completed",
          conclusion: "neutral",
          output: expect.objectContaining({
            title: "Nothing to scan",
            summary: "Nothing to scan: no changed files.",
          }),
        }),
      );
      // Ensure it never produces success conclusion when fileCount is 0
      expect(o.rest.checks.create.mock.calls[0][0].conclusion).not.toBe("success");
    });

    it("explains 'unsupported file types' when emptyReason is provided", async () => {
      const o = mk();
      await postScanCheckRun(o, {
        ...base,
        decision: "PASS",
        fileCount: 0,
        findingsCount: 0,
        emptyReason: "unsupported file types",
      });

      expect(o.rest.checks.create).toHaveBeenCalledWith(
        expect.objectContaining({
          conclusion: "neutral",
          output: expect.objectContaining({
            title: "Nothing to scan",
            summary: "Nothing to scan: unsupported file types.",
          }),
        }),
      );
    });

    it("explains 'all paths ignored' when emptyReason is provided", async () => {
      const o = mk();
      await postScanCheckRun(o, {
        ...base,
        decision: "PASS",
        fileCount: 0,
        findingsCount: 0,
        emptyReason: "all paths ignored",
      });

      expect(o.rest.checks.create).toHaveBeenCalledWith(
        expect.objectContaining({
          conclusion: "neutral",
          output: expect.objectContaining({
            title: "Nothing to scan",
            summary: "Nothing to scan: all paths ignored.",
          }),
        }),
      );
    });

    it("updates existing check run with neutral conclusion and 'Nothing to scan' title", async () => {
      const o = mk(777);
      await postScanCheckRun(o, {
        ...base,
        decision: "PASS",
        fileCount: 0,
        findingsCount: 0,
        checkRunId: 777,
        emptyReason: "unsupported file types",
      });

      expect(o.rest.checks.create).not.toHaveBeenCalled();
      expect(o.rest.checks.update).toHaveBeenCalledWith(
        expect.objectContaining({
          check_run_id: 777,
          conclusion: "neutral",
          output: expect.objectContaining({
            title: "Nothing to scan",
            summary: "Nothing to scan: unsupported file types.",
          }),
        }),
      );
    });
  });
});

describe("postScanErrorCheckRun", () => {
  it("is fail-closed", async () => {
    const o = mk();
    await postScanErrorCheckRun(o, { owner: "o", repo: "r", headSha: "abc", reason: "boom" });
    const arg = o.rest.checks.create.mock.calls[0][0];
    expect(arg.name).toBe(SCAN_CHECK_NAME);
    expect(arg.conclusion).toBe("failure");
    expect(arg.output.summary).toContain("boom");
  });

  it("updates existing check run on error when checkRunId is provided (#1863)", async () => {
    const o = mk(777);
    await postScanErrorCheckRun(o, {
      owner: "o",
      repo: "r",
      headSha: "abc",
      reason: "Rate limit timeout",
      checkRunId: 777,
    });

    expect(o.rest.checks.create).not.toHaveBeenCalled();
    expect(o.rest.checks.update).toHaveBeenCalledTimes(1);
    expect(o.rest.checks.update).toHaveBeenCalledWith(
      expect.objectContaining({
        owner: "o",
        repo: "r",
        check_run_id: 777,
        name: SCAN_CHECK_NAME,
        status: "completed",
        conclusion: "failure",
      }),
    );
  });
});

describe("postScanCancelledCheckRun (#1894)", () => {
  it("creates a completed check run with conclusion neutral by default and explanatory message", async () => {
    const o = mk();
    await postScanCancelledCheckRun(o, {
      owner: "owner",
      repo: "repo",
      headSha: "commit123",
      reason: "Worker rescheduled during deployment",
    });

    expect(o.rest.checks.create).toHaveBeenCalledTimes(1);
    const arg = o.rest.checks.create.mock.calls[0][0];
    expect(arg.name).toBe(SCAN_CHECK_NAME);
    expect(arg.status).toBe("completed");
    expect(arg.conclusion).toBe("neutral");
    expect(arg.output.title).toBe("Scan Interrupted");
    expect(arg.output.summary).toContain("Worker rescheduled during deployment");
  });

  it("updates existing check run with conclusion cancelled when requested", async () => {
    const o = mk(888);
    await postScanCancelledCheckRun(o, {
      owner: "owner",
      repo: "repo",
      headSha: "commit123",
      checkRunId: 888,
      conclusion: "cancelled",
    });

    expect(o.rest.checks.create).not.toHaveBeenCalled();
    expect(o.rest.checks.update).toHaveBeenCalledTimes(1);
    const arg = o.rest.checks.update.mock.calls[0][0];
    expect(arg.check_run_id).toBe(888);
    expect(arg.name).toBe(SCAN_CHECK_NAME);
    expect(arg.status).toBe("completed");
    expect(arg.conclusion).toBe("cancelled");
  });
});

describe("mapSeverityToAnnotationLevel", () => {
  it("maps CRITICAL and HIGH to failure", () => {
    expect(mapSeverityToAnnotationLevel("CRITICAL")).toBe("failure");
    expect(mapSeverityToAnnotationLevel("critical")).toBe("failure");
    expect(mapSeverityToAnnotationLevel("HIGH")).toBe("failure");
    expect(mapSeverityToAnnotationLevel("high")).toBe("failure");
    expect(mapSeverityToAnnotationLevel("ERROR")).toBe("failure");
    expect(mapSeverityToAnnotationLevel("SEV1")).toBe("failure");
  });

  it("maps MEDIUM to warning", () => {
    expect(mapSeverityToAnnotationLevel("MEDIUM")).toBe("warning");
    expect(mapSeverityToAnnotationLevel("medium")).toBe("warning");
    expect(mapSeverityToAnnotationLevel("WARN")).toBe("warning");
    expect(mapSeverityToAnnotationLevel("WARNING")).toBe("warning");
    expect(mapSeverityToAnnotationLevel("MODERATE")).toBe("warning");
  });

  it("maps LOW, INFO, and NONE to notice", () => {
    expect(mapSeverityToAnnotationLevel("LOW")).toBe("notice");
    expect(mapSeverityToAnnotationLevel("low")).toBe("notice");
    expect(mapSeverityToAnnotationLevel("INFO")).toBe("notice");
    expect(mapSeverityToAnnotationLevel("NONE")).toBe("notice");
    expect(mapSeverityToAnnotationLevel("NOTE")).toBe("notice");
  });

  it("falls back to warning for unknown or null severities", () => {
    expect(mapSeverityToAnnotationLevel(null)).toBe("warning");
    expect(mapSeverityToAnnotationLevel(undefined)).toBe("warning");
    expect(mapSeverityToAnnotationLevel("UNKNOWN_VALUE")).toBe("warning");
  });
});

describe("findingToAnnotation", () => {
  it("maps a finding with fileLocation, line range, and severity to an annotation", () => {
    const annotation = findingToAnnotation({
      fileLocation: "src/auth/jwt.ts",
      lineStart: 12,
      lineEnd: 15,
      severity: "HIGH",
      type: "VULNERABILITY",
      description: "Insecure JWT signing",
      codeSnippet: "jwt.sign(payload, secret, { algorithm: 'none' })",
    });

    expect(annotation).toEqual({
      path: "src/auth/jwt.ts",
      start_line: 12,
      end_line: 15,
      annotation_level: "failure",
      title: "VULNERABILITY",
      message: "Insecure JWT signing\n\njwt.sign(payload, secret, { algorithm: 'none' })",
      raw_details: "jwt.sign(payload, secret, { algorithm: 'none' })",
    });
  });

  it("normalizes path with leading slashes or Windows backslashes", () => {
    const annotation = findingToAnnotation({
      fileLocation: ".\\src\\services\\user.ts",
      lineStart: 5,
      severity: "LOW",
    });

    expect(annotation?.path).toBe("src/services/user.ts");
    expect(annotation?.start_line).toBe(5);
    expect(annotation?.end_line).toBe(5);
    expect(annotation?.annotation_level).toBe("notice");
  });

  it("defaults end_line to start_line if lineEnd is omitted or before start_line", () => {
    const singleLine = findingToAnnotation({
      fileLocation: "src/config.ts",
      lineStart: 18,
      severity: "MEDIUM",
    });
    expect(singleLine?.start_line).toBe(18);
    expect(singleLine?.end_line).toBe(18);

    const reversed = findingToAnnotation({
      fileLocation: "src/config.ts",
      lineStart: 25,
      lineEnd: 20,
      severity: "MEDIUM",
    });
    expect(reversed?.start_line).toBe(25);
    expect(reversed?.end_line).toBe(25);
  });

  it("skips findings without line information", () => {
    expect(findingToAnnotation({ fileLocation: "src/main.ts" })).toBeNull();
    expect(findingToAnnotation({ fileLocation: "src/main.ts", lineStart: null })).toBeNull();
    expect(findingToAnnotation({ fileLocation: "src/main.ts", lineStart: undefined })).toBeNull();
    expect(findingToAnnotation({ fileLocation: "src/main.ts", lineStart: 0 })).toBeNull();
    expect(findingToAnnotation({ fileLocation: "src/main.ts", lineStart: -10 })).toBeNull();
    expect(findingToAnnotation({ fileLocation: "src/main.ts", lineStart: "invalid" })).toBeNull();
  });

  it("skips findings without file information", () => {
    expect(findingToAnnotation({ lineStart: 10, severity: "HIGH" })).toBeNull();
    expect(findingToAnnotation({ fileLocation: "", lineStart: 10 })).toBeNull();
    expect(findingToAnnotation({ fileLocation: "   ", lineStart: 10 })).toBeNull();
  });

  it("never puts a secret value in an annotation; uses the redacted snippet", () => {
    const rawSecret = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";
    const snippetWithSecret = `const token = "${rawSecret}";`;
    const descWithSecret = `Exposed secret token: ${rawSecret}`;

    const annotation = findingToAnnotation({
      fileLocation: "src/credentials.ts",
      lineStart: 7,
      lineEnd: 7,
      type: "SECRET",
      severity: "CRITICAL",
      description: descWithSecret,
      codeSnippet: snippetWithSecret,
    });

    expect(annotation).not.toBeNull();
    const serialized = JSON.stringify(annotation);

    // Ensure raw secret is NEVER in the annotation
    expect(serialized).not.toContain(rawSecret);

    // Ensure the redacted snippet is used
    expect(annotation?.raw_details).toContain("[REDACTED_BY_THE_PROFESSOR]");
    expect(annotation?.message).toContain("[REDACTED_BY_THE_PROFESSOR]");
    expect(annotation?.message).toContain('const token = "[REDACTED_BY_THE_PROFESSOR]";');
    expect(annotation?.annotation_level).toBe("failure");
  });
});

describe("buildCheckAnnotations", () => {
  it("filters out invalid findings and returns only valid annotations", () => {
    const findings = [
      { fileLocation: "src/a.ts", lineStart: 1, severity: "LOW" },
      { fileLocation: "src/b.ts" }, // missing line
      null,
      { lineStart: 5, severity: "HIGH" }, // missing file
      { fileLocation: "src/c.ts", lineStart: 10, lineEnd: 12, severity: "HIGH" },
    ];

    const annotations = buildCheckAnnotations(findings);
    expect(annotations).toHaveLength(2);
    expect(annotations[0].path).toBe("src/c.ts");
    expect(annotations[1].path).toBe("src/a.ts");
  });

  it("handles empty or null findings gracefully", () => {
    expect(buildCheckAnnotations([])).toEqual([]);
    expect(buildCheckAnnotations(null)).toEqual([]);
    expect(buildCheckAnnotations(undefined)).toEqual([]);
  });
});

describe("Batching annotations (Checks API limit of 50 per call)", () => {
  it("sends up to 50 annotations in a single checks.create call", async () => {
    const o = mk();
    const findings = Array.from({ length: 50 }, (_, i) => ({
      fileLocation: `src/file-${i}.ts`,
      lineStart: i + 1,
      lineEnd: i + 1,
      severity: "HIGH",
      description: `Issue ${i + 1}`,
    }));

    await postScanCheckRun(o, { ...base, decision: "PASS", findings });

    expect(o.rest.checks.create).toHaveBeenCalledTimes(1);
    const createArg = o.rest.checks.create.mock.calls[0][0];
    expect(createArg.output.annotations).toHaveLength(50);
    expect(o.rest.checks.update).not.toHaveBeenCalled();
  });

  it("batches annotations with more than 50 findings across create and update calls, highest severity first", async () => {
    const o = mk(456);
    // 125 findings: even indices (63) = CRITICAL -> failure, odd indices (62) = MEDIUM -> warning
    const findings = Array.from({ length: 125 }, (_, i) => ({
      fileLocation: `src/file-${i}.ts`,
      lineStart: i + 1,
      lineEnd: i + 1,
      severity: i % 2 === 0 ? "CRITICAL" : "MEDIUM",
      description: `Finding number ${i + 1}`,
      codeSnippet: `console.log('line ${i + 1}');`,
    }));

    await postScanCheckRun(o, {
      ...base,
      decision: "BLOCKED",
      findingsCount: 125,
      findings,
    });

    // 1 create call with first 50 CRITICAL annotations (even indices 0..98)
    expect(o.rest.checks.create).toHaveBeenCalledTimes(1);
    const createArg = o.rest.checks.create.mock.calls[0][0];
    expect(createArg.conclusion).toBe("failure");
    expect(createArg.output.annotations).toHaveLength(ANNOTATION_BATCH_SIZE);
    expect(createArg.output.annotations[0].path).toBe("src/file-0.ts");
    expect(createArg.output.annotations[0].annotation_level).toBe("failure");
    expect(createArg.output.annotations[49].path).toBe("src/file-98.ts");
    expect(createArg.output.annotations[49].annotation_level).toBe("failure");

    // 2 update calls for the remaining 75 annotations (13 CRITICAL + 37 MEDIUM, then 25 MEDIUM)
    expect(o.rest.checks.update).toHaveBeenCalledTimes(2);

    const update1 = o.rest.checks.update.mock.calls[0][0];
    expect(update1.check_run_id).toBe(456);
    expect(update1.output.annotations).toHaveLength(50);
    expect(update1.output.annotations[0].path).toBe("src/file-100.ts");
    expect(update1.output.annotations[0].annotation_level).toBe("failure");
    expect(update1.output.annotations[12].path).toBe("src/file-124.ts");
    expect(update1.output.annotations[13].path).toBe("src/file-1.ts");
    expect(update1.output.annotations[13].annotation_level).toBe("warning");
    expect(update1.output.annotations[49].path).toBe("src/file-73.ts");

    const update2 = o.rest.checks.update.mock.calls[1][0];
    expect(update2.check_run_id).toBe(456);
    expect(update2.output.annotations).toHaveLength(25);
    expect(update2.output.annotations[0].path).toBe("src/file-75.ts");
    expect(update2.output.annotations[0].annotation_level).toBe("warning");
    expect(update2.output.annotations[24].path).toBe("src/file-123.ts");
    expect(update2.output.annotations[24].annotation_level).toBe("warning");
  });

  it("handles exactly 51 findings (50 in create, 1 in update)", async () => {
    const o = mk(789);
    const findings = Array.from({ length: 51 }, (_, i) => ({
      fileLocation: `src/file-${i}.ts`,
      lineStart: i + 1,
      severity: "LOW",
    }));

    await postScanCheckRun(o, { ...base, decision: "PASS", findings });

    expect(o.rest.checks.create).toHaveBeenCalledTimes(1);
    expect(o.rest.checks.create.mock.calls[0][0].output.annotations).toHaveLength(50);

    expect(o.rest.checks.update).toHaveBeenCalledTimes(1);
    expect(o.rest.checks.update.mock.calls[0][0].check_run_id).toBe(789);
    expect(o.rest.checks.update.mock.calls[0][0].output.annotations).toHaveLength(1);
  });

  it("does not include annotations key if no valid annotations exist", async () => {
    const o = mk();
    await postScanCheckRun(o, {
      ...base,
      decision: "PASS",
      findings: [{ fileLocation: "src/no-line.ts" }],
    });

    expect(o.rest.checks.create).toHaveBeenCalledTimes(1);
    expect(o.rest.checks.create.mock.calls[0][0].output.annotations).toBeUndefined();
    expect(o.rest.checks.update).not.toHaveBeenCalled();
  });

  it("handles partial scan check run with neutral conclusion and unscanned files list (#1981)", async () => {
    const o = mk();
    await postScanCheckRun(o, {
      ...base,
      decision: "BLOCKED",
      findingsCount: 2,
      fileCount: 5,
      isPartial: true,
      unscannedFiles: [
        { filename: "src/slow.ts", reason: "scan timeout budget of 120s exceeded" },
        { filename: "src/large.ts", reason: "oversized" },
      ],
    });

    expect(o.rest.checks.create).toHaveBeenCalledTimes(1);
    const callArg = o.rest.checks.create.mock.calls[0][0];
    expect(callArg.conclusion).toBe("neutral");
    expect(callArg.output.title).toBe("Policy Decision: PARTIAL (2 issues in 5 analyzed files)");
    expect(callArg.output.summary).toContain("Partial Scan — Unscanned Files (2)");
    expect(callArg.output.summary).toContain("`src/slow.ts`: scan timeout budget of 120s exceeded");
    expect(callArg.output.summary).toContain("`src/large.ts`: oversized");
  });

  it("states the scan is partial in Check Run summary when isPartial is true without unscannedFiles (#2596)", async () => {
    const o = mk();
    await postScanCheckRun(o, {
      ...base,
      decision: "PASS",
      findingsCount: 0,
      fileCount: 3000,
      isPartial: true,
      notice:
        "⚠️ Partial scan: GitHub's Pull Request Files API returns at most 3,000 files per pull request. Only 3000 of 3450 changed files were analysed.",
    });

    const callArg = o.rest.checks.create.mock.calls[0][0];
    expect(callArg.conclusion).toBe("neutral");
    expect(callArg.output.title).toBe("Policy Decision: PARTIAL (0 issues in 3000 analyzed files)");
    expect(callArg.output.summary).toContain("Partial scan");
    expect(callArg.output.summary).toContain("3,000");

    const oNoNotice = mk();
    await postScanCheckRun(oNoNotice, {
      ...base,
      decision: "PASS",
      findingsCount: 0,
      fileCount: 3000,
      isPartial: true,
    });
    const noNoticeArg = oNoNotice.rest.checks.create.mock.calls[0][0];
    expect(noNoticeArg.output.summary).toContain("Partial Scan");
  });
});

describe("postScanSkippedCheckRun (#1982)", () => {
  it("creates a neutral check run with reason for skipped PR", async () => {
    const o = mk();
    await postScanSkippedCheckRun(o as any, {
      owner: "acme",
      repo: "repo",
      headSha: "head123",
      reason: "Pull request is a draft and skipDrafts is enabled.",
    });

    expect(o.rest.checks.create).toHaveBeenCalledWith({
      owner: "acme",
      repo: "repo",
      name: SCAN_CHECK_NAME,
      head_sha: "head123",
      status: "completed",
      conclusion: "neutral",
      output: {
        title: "SecureFlow — Scan Skipped",
        summary: "Pull request is a draft and skipDrafts is enabled.",
      },
    });
  });

  it("updates existing check run when checkRunId is provided", async () => {
    const o = mk();
    await postScanSkippedCheckRun(o as any, {
      owner: "acme",
      repo: "repo",
      headSha: "head123",
      reason: "Author @dependabot[bot] is excluded by skipAuthors.",
      checkRunId: 888,
    });

    expect(o.rest.checks.update).toHaveBeenCalledWith({
      owner: "acme",
      repo: "repo",
      check_run_id: 888,
      name: SCAN_CHECK_NAME,
      head_sha: "head123",
      status: "completed",
      conclusion: "neutral",
      output: {
        title: "SecureFlow — Scan Skipped",
        summary: "Author @dependabot[bot] is excluded by skipAuthors.",
      },
    });
    expect(o.rest.checks.create).not.toHaveBeenCalled();
  });
});

describe("Check Run annotations diff filtering, severity ordering & summary (#2403)", () => {
  it("annotates only diff lines when commentableLinesByFile is supplied and counts unannotated findings (#2403)", () => {
    const diffLines = new Map<string, Set<number>>([
      ["src/auth.ts", new Set([10, 11, 12])],
      ["src/api.ts", new Set([5])],
    ]);

    const built = buildScanCheckRunOutput({
      decision: "BLOCKED",
      findingsCount: 5,
      fileCount: 2,
      notice: "Gate: blockOn=CRITICAL",
      commentableLinesByFile: diffLines,
      findings: [
        { fileLocation: "src/auth.ts", lineStart: 10, lineEnd: 15, severity: "LOW", type: "Note" },
        { fileLocation: "src/api.ts", lineStart: 5, severity: "CRITICAL", type: "Secret Leak" },
        { fileLocation: "src/auth.ts", lineStart: 42, severity: "HIGH", type: "Out of Diff Line" },
        {
          fileLocation: "src/other.ts",
          lineStart: 3,
          severity: "MEDIUM",
          type: "File Not In Diff",
        },
        { fileLocation: "src/auth.ts", severity: "LOW", type: "Missing Line" },
      ],
    });

    expect(built.unannotatedCount).toBe(3);
    expect(built.annotationBatches).toHaveLength(1);
    expect(built.annotationBatches[0]).toHaveLength(2);

    // Ordered highest severity first: CRITICAL before LOW
    expect(built.annotationBatches[0][0]).toEqual(
      expect.objectContaining({
        path: "src/api.ts",
        start_line: 5,
        end_line: 5,
        annotation_level: "failure",
        title: "Secret Leak",
      }),
    );
    expect(built.annotationBatches[0][1]).toEqual(
      expect.objectContaining({
        path: "src/auth.ts",
        start_line: 10,
        end_line: 12,
        annotation_level: "notice",
        title: "Note",
      }),
    );

    expect(built.summary).toContain(
      "SecureFlow detected 5 potential security issues across 2 analyzed file(s).",
    );
    expect(built.summary).toContain("Gate: blockOn=CRITICAL");
    expect(built.summary).toContain("3 finding(s) could not be annotated inline");
    expect(built.summary).toContain("**Severity breakdown:**");
    expect(built.summary).toContain("### Findings Summary (2)");
    expect(built.summary).toContain("- 🔴 CRITICAL | **Secret Leak** (`src/api.ts:5`)");
    expect(built.summary).toContain("- 🔵 LOW | **Note** (`src/auth.ts:10`)");
  });

  it("orders mixed severities CRITICAL > HIGH > MEDIUM > LOW > INFO before batching (#2403)", () => {
    const annotations = buildCheckAnnotations([
      { fileLocation: "a.ts", lineStart: 1, severity: "INFO", type: "Info" },
      { fileLocation: "b.ts", lineStart: 2, severity: "LOW", type: "Low" },
      { fileLocation: "c.ts", lineStart: 3, severity: "MEDIUM", type: "Medium" },
      { fileLocation: "d.ts", lineStart: 4, severity: "HIGH", type: "High" },
      { fileLocation: "e.ts", lineStart: 5, severity: "CRITICAL", type: "Critical" },
    ]);

    expect(annotations.map((a) => a.title)).toEqual(["Critical", "High", "Medium", "Low", "Info"]);
    expect(annotations.map((a) => a.annotation_level)).toEqual([
      "failure",
      "failure",
      "warning",
      "notice",
      "notice",
    ]);
  });

  it("does not include unannotated note in summary when all findings are annotated (#2403)", () => {
    const built = buildScanCheckRunOutput({
      decision: "REVIEW REQUIRED",
      findingsCount: 1,
      fileCount: 1,
      findings: [{ fileLocation: "src/app.ts", lineStart: 8, severity: "MEDIUM" }],
    });

    expect(built.unannotatedCount).toBe(0);
    expect(built.summary).not.toContain("could not be annotated");
  });
});

describe("buildScanCheckRunOutput unscanned/truncated handling (#2359)", () => {
  it("marks check run neutral and lists skipped/truncated files even with 0 findings", () => {
    const o = mk();
    return postScanCheckRun(o, {
      ...base,
      decision: "PASS",
      findingsCount: 0,
      fileCount: 2,
      unscannedFiles: [
        { filename: "src/giant.ts", reason: "oversized" },
        { filename: "src/minified.js", reason: "truncated" },
      ],
    }).then(() => {
      const payload = o.rest.checks.create.mock.calls[0][0];
      expect(payload.conclusion).toBe("neutral");
      expect(payload.output.title).toContain("PARTIAL");
      expect(payload.output.summary).toContain("`src/giant.ts`: oversized");
      expect(payload.output.summary).toContain("`src/minified.js`: truncated");
    });
  });
});

describe("Progressive Check Run stage & timeout helpers (#2553)", () => {
  it("creates a queued Check Run and updates it through in_progress stages until completed", async () => {
    const o = mk(4242);

    const queued = await postQueuedCheckRun(o, {
      owner: "o",
      repo: "r",
      headSha: "sha-1",
    });

    expect(queued.checkRunId).toBe(4242);
    expect(o.rest.checks.create).toHaveBeenCalledWith(
      expect.objectContaining({
        name: SCAN_CHECK_NAME,
        head_sha: "sha-1",
        status: "queued",
        output: expect.objectContaining({ title: "Scan queued" }),
      }),
    );

    await postInProgressCheckRun(o, {
      owner: "o",
      repo: "r",
      headSha: "sha-1",
      checkRunId: queued.checkRunId,
      stage: "analyzing",
      filesCount: 4,
    });

    expect(o.rest.checks.update).toHaveBeenCalledWith(
      expect.objectContaining({
        check_run_id: 4242,
        status: "in_progress",
        output: expect.objectContaining({
          title: "Analyzing 4 changed file(s)",
        }),
      }),
    );

    await postScanCheckRun(o, {
      ...base,
      decision: "PASS",
      checkRunId: queued.checkRunId,
    });

    expect(o.rest.checks.update.mock.calls[1][0]).toMatchObject({
      check_run_id: 4242,
      status: "completed",
      conclusion: "success",
    });
  });

  it("concludes an existing Check Run as timed_out with a clear reason", async () => {
    const o = mk(777);

    await postScanTimeoutCheckRun(o, {
      owner: "o",
      repo: "r",
      headSha: "sha-timeout",
      checkRunId: 777,
      reason: "Groq request timed out after 60s",
    });

    expect(o.rest.checks.update).toHaveBeenCalledWith(
      expect.objectContaining({
        check_run_id: 777,
        status: "completed",
        conclusion: "timed_out",
        output: expect.objectContaining({
          title: "Scan timed out",
          summary: expect.stringContaining("Groq request timed out after 60s"),
        }),
      }),
    );

    expect(
      isTimeoutCheckRunError(Object.assign(new Error("Request timeout"), { name: "TimeoutError" })),
    ).toBe(true);
    expect(
      isTimeoutCheckRunError(Object.assign(new Error("connect ETIMEDOUT"), { code: "ETIMEDOUT" })),
    ).toBe(true);
    expect(isTimeoutCheckRunError(new Error("Database constraint violation"))).toBe(false);
  });

  it("debounces rapid intermediate stage updates and backs off on GitHub API rate limits", async () => {
    const updateMock = vi
      .fn()
      .mockResolvedValueOnce({ data: { id: 555 }, headers: { "x-ratelimit-remaining": "50" } })
      .mockRejectedValueOnce(
        Object.assign(new Error("API rate limit exceeded"), {
          status: 403,
          response: { headers: { "retry-after": "30" } },
        }),
      );

    const client = {
      rest: {
        checks: {
          create: vi.fn().mockResolvedValue({ data: { id: 555 } }),
          update: updateMock,
        },
      },
    };

    const tracker = createCheckRunStageTracker(client, {
      owner: "o",
      repo: "r",
      headSha: "sha-rl",
      checkRunId: 555,
      minUpdateIntervalMs: 10_000,
    });

    // First stage update runs
    await tracker.updateStage("fetching_diff");
    expect(updateMock).toHaveBeenCalledTimes(1);

    // Rapid second non-forced update within minUpdateIntervalMs is debounced
    await tracker.updateStage("analyzing", { filesCount: 2 });
    expect(updateMock).toHaveBeenCalledTimes(1);

    // Forced stage update hits 403 rate limit -> marks tracker rate-limited without throwing
    await tracker.updateStage("analyzing", { filesCount: 2, force: true });
    expect(updateMock).toHaveBeenCalledTimes(2);
    expect(tracker.isRateLimited()).toBe(true);

    // Subsequent forced stage updates skip API calls while rate-limited
    await tracker.updateStage("finalizing", { force: true });
    expect(updateMock).toHaveBeenCalledTimes(2);
  });
});

describe("Check Run summary fallback for line-less findings & batching (#2502)", () => {
  it("omits line-less findings from annotations and lists them masked in the summary sorted by severity", async () => {
    const o = mk(502);
    const rawSecret = "ghp_1234567890abcdefghijklmnopqrstuv";

    await postScanCheckRun(o, {
      ...base,
      decision: "BLOCKED",
      findingsCount: 3,
      fileCount: 2,
      commentableLinesByFile: new Map([["src/app.ts", new Set([10])]]),
      findings: [
        {
          fileLocation: "src/app.ts",
          lineStart: 10,
          severity: "MEDIUM",
          type: "XSS",
          description: "Unescaped template output",
        },
        {
          fileLocation: "src/config.ts",
          severity: "CRITICAL",
          type: "Hardcoded Token",
          description: `Token leaked: ${rawSecret}`,
        },
        {
          fileLocation: "src/app.ts",
          lineStart: 99, // outside PR diff lines
          severity: "LOW",
          type: "Out of Diff",
          description: "Legacy helper issue",
        },
      ],
    });

    expect(o.rest.checks.create).toHaveBeenCalledTimes(1);
    const payload = o.rest.checks.create.mock.calls[0][0];

    expect(payload.output.annotations).toEqual([
      expect.objectContaining({
        path: "src/app.ts",
        start_line: 10,
        annotation_level: "warning",
        title: "XSS",
      }),
    ]);

    expect(payload.output.summary).toContain("2 finding(s) could not be annotated inline");
    expect(payload.output.summary).toContain("- **[CRITICAL]** Hardcoded Token (`src/config.ts`):");
    expect(payload.output.summary).toContain(
      "- **[LOW]** Out of Diff (`src/app.ts:99`): Legacy helper issue",
    );
    expect(payload.output.summary).not.toContain(rawSecret);

    // CRITICAL entry must appear before LOW entry in the summary list
    const criticalIdx = payload.output.summary.indexOf("**[CRITICAL]** Hardcoded Token");
    const lowIdx = payload.output.summary.indexOf("**[LOW]** Out of Diff");
    expect(criticalIdx).toBeGreaterThan(-1);
    expect(lowIdx).toBeGreaterThan(criticalIdx);
  });

  it("batches annotated diff findings by 50 while keeping line-less findings only in the summary", async () => {
    const o = mk(909);
    const diffLines = new Map<string, Set<number>>([
      ["src/handler.ts", new Set(Array.from({ length: 55 }, (_, i) => i + 1))],
    ]);

    const findings = [
      ...Array.from({ length: 55 }, (_, i) => ({
        fileLocation: "src/handler.ts",
        lineStart: i + 1,
        severity: i < 20 ? "HIGH" : i < 40 ? "MEDIUM" : "LOW",
        type: `Issue ${i + 1}`,
        description: `Line finding ${i + 1}`,
      })),
      {
        fileLocation: "src/global.ts",
        severity: "CRITICAL",
        type: "Missing Auth",
        description: "Global middleware missing auth check",
      },
      {
        severity: "MEDIUM",
        type: "Repo Misconfig",
        description: "No file or line metadata",
      },
    ];

    await postScanCheckRun(o, {
      ...base,
      decision: "BLOCKED",
      findingsCount: findings.length,
      fileCount: 2,
      commentableLinesByFile: diffLines,
      findings,
    });

    expect(o.rest.checks.create).toHaveBeenCalledTimes(1);
    const createCall = o.rest.checks.create.mock.calls[0][0];
    expect(createCall.output.annotations).toHaveLength(50);
    expect(createCall.output.annotations[0].annotation_level).toBe("failure");
    expect(createCall.output.annotations[20].annotation_level).toBe("warning");
    expect(createCall.output.annotations[40].annotation_level).toBe("notice");

    expect(o.rest.checks.update).toHaveBeenCalledTimes(1);
    const updateCall = o.rest.checks.update.mock.calls[0][0];
    expect(updateCall.output.annotations).toHaveLength(5);
    expect(
      updateCall.output.annotations.every(
        (a: { annotation_level: string }) => a.annotation_level === "notice",
      ),
    ).toBe(true);

    expect(createCall.output.summary).toContain(
      "**[CRITICAL]** Missing Auth (`src/global.ts`): Global middleware missing auth check",
    );
    expect(createCall.output.summary).toContain(
      "**[MEDIUM]** Repo Misconfig: No file or line metadata",
    );
  });

  it("caps oversized lists of unannotated findings within the GitHub summary limit", () => {
    const manyUnannotated = Array.from({ length: 450 }, (_, i) => ({
      fileLocation: `src/services/very-long-service-name-${i}/controller.ts`,
      severity: "HIGH",
      type: "Missing Authorization Check",
      description:
        "Detailed explanation describing why this repository-wide pattern needs remediation before merge. ".repeat(
          2,
        ),
    }));

    const built = buildScanCheckRunOutput({
      decision: "BLOCKED",
      findingsCount: manyUnannotated.length,
      fileCount: 450,
      findings: manyUnannotated,
    });

    expect(built.annotationBatches).toEqual([]);
    expect(built.unannotatedCount).toBe(450);
    expect(built.summary.length).toBeLessThanOrEqual(65_535);
    expect(built.summary).toContain("more finding(s)");
  });
});

describe("Check Run details_url and summary footer (#2720)", () => {
  it("resolves safe base URLs, strips secrets/credentials/queries, and falls back to undefined when missing", () => {
    expect(resolveDashboardBaseUrl(undefined)).toBeUndefined();
    expect(resolveDashboardBaseUrl("")).toBeUndefined();
    expect(resolveDashboardBaseUrl("   ")).toBeUndefined();
    expect(resolveDashboardBaseUrl("not-a-url")).toBeUndefined();
    expect(resolveDashboardBaseUrl("javascript:alert(1)")).toBeUndefined();

    expect(resolveDashboardBaseUrl("https://app.secureflow.dev///")).toBe(
      "https://app.secureflow.dev",
    );
    expect(
      resolveDashboardBaseUrl("https://user:ghs_secret@app.secureflow.dev/sub/?token=abc#frag"),
    ).toBe("https://app.secureflow.dev/sub");

    expect(
      buildCheckRunDetailsUrl({
        baseUrl: "https://app.secureflow.dev/",
        scanResultId: "scan 123",
        pullRequestId: "pr-1",
      }),
    ).toBe("https://app.secureflow.dev/dashboard/scans/scan%20123");

    expect(
      buildCheckRunDetailsUrl({
        baseUrl: "https://app.secureflow.dev",
        pullRequestId: "pr-42",
        repositoryId: "repo-9",
      }),
    ).toBe("https://app.secureflow.dev/dashboard/pull-requests/pr-42");

    expect(
      buildCheckRunDetailsUrl({
        baseUrl: "https://app.secureflow.dev",
        repositoryId: "repo-9",
      }),
    ).toBe("https://app.secureflow.dev/dashboard/repositories/repo-9");

    expect(
      buildCheckRunDetailsUrl({
        baseUrl: "https://app.secureflow.dev",
      }),
    ).toBe("https://app.secureflow.dev/dashboard");

    expect(buildCheckRunDetailsUrl({ baseUrl: "", scanResultId: "scan-1" })).toBeUndefined();
  });

  it("sets details_url and matching footer link across created/updated Check Runs when NEXT_PUBLIC_APP_URL is set", async () => {
    const prev = process.env.NEXT_PUBLIC_APP_URL;
    process.env.NEXT_PUBLIC_APP_URL = "https://secureflow.example.com/";
    try {
      const o = mk(777);

      await postScanCheckRun(o, {
        ...base,
        decision: "BLOCKED",
        scanResultId: "scan-abc",
      });
      const createPayload = o.rest.checks.create.mock.calls[0][0];
      expect(createPayload.details_url).toBe(
        "https://secureflow.example.com/dashboard/scans/scan-abc",
      );
      expect(createPayload.output.summary).toContain(
        "https://secureflow.example.com/dashboard/scans/scan-abc",
      );

      await postScanCheckRun(o, {
        ...base,
        decision: "PASS",
        checkRunId: 777,
        pullRequestId: "pr-77",
      });
      const updatePayload = o.rest.checks.update.mock.calls[0][0];
      expect(updatePayload.details_url).toBe(
        "https://secureflow.example.com/dashboard/pull-requests/pr-77",
      );
      expect(updatePayload.output.summary).toContain(
        "https://secureflow.example.com/dashboard/pull-requests/pr-77",
      );

      await postQueuedCheckRun(o, { owner: "o", repo: "r", headSha: "abc" });
      expect(o.rest.checks.create.mock.calls[1][0]).toMatchObject({
        status: "queued",
        details_url: "https://secureflow.example.com/dashboard",
      });
      expect(o.rest.checks.create.mock.calls[1][0].output.summary).toContain(
        "https://secureflow.example.com/dashboard",
      );

      await postInProgressCheckRun(o, {
        owner: "o",
        repo: "r",
        headSha: "abc",
        checkRunId: 777,
        pullRequestId: "pr-77",
      });
      expect(o.rest.checks.update.mock.calls[1][0]).toMatchObject({
        status: "in_progress",
        details_url: "https://secureflow.example.com/dashboard/pull-requests/pr-77",
      });

      await postScanSkippedCheckRun(o, {
        owner: "o",
        repo: "r",
        headSha: "abc",
        reason: "draft",
        repositoryId: "repo-1",
      });
      expect(o.rest.checks.create.mock.calls[2][0].details_url).toBe(
        "https://secureflow.example.com/dashboard/repositories/repo-1",
      );

      await postScanErrorCheckRun(o, { owner: "o", repo: "r", headSha: "abc", reason: "err" });
      await postScanCancelledCheckRun(o, { owner: "o", repo: "r", headSha: "abc" });
      await postScanTimeoutCheckRun(o, { owner: "o", repo: "r", headSha: "abc" });
      expect(o.rest.checks.create.mock.calls[3][0].details_url).toBe(
        "https://secureflow.example.com/dashboard",
      );
      expect(o.rest.checks.create.mock.calls[4][0].details_url).toBe(
        "https://secureflow.example.com/dashboard",
      );
      expect(o.rest.checks.create.mock.calls[5][0].details_url).toBe(
        "https://secureflow.example.com/dashboard",
      );

      const tracker = createCheckRunStageTracker(o, {
        owner: "o",
        repo: "r",
        headSha: "abc",
        pullRequestId: "pr-track",
      });
      await tracker.updateStage("analyzing", { filesCount: 3, force: true });
      expect(o.rest.checks.create.mock.calls[6][0].details_url).toBe(
        "https://secureflow.example.com/dashboard/pull-requests/pr-track",
      );
    } finally {
      if (prev === undefined) delete process.env.NEXT_PUBLIC_APP_URL;
      else process.env.NEXT_PUBLIC_APP_URL = prev;
    }
  });

  it("falls back to no details_url and no footer link when base URL is missing", async () => {
    const prev = process.env.NEXT_PUBLIC_APP_URL;
    delete process.env.NEXT_PUBLIC_APP_URL;
    try {
      const o = mk(888);
      await postScanCheckRun(o, {
        ...base,
        decision: "PASS",
        scanResultId: "scan-1",
      });
      const payload = o.rest.checks.create.mock.calls[0][0];
      expect("details_url" in payload).toBe(false);
      expect(payload.output.summary).not.toContain("View full scan details");
      expect(appendCheckRunDetailsFooter("Base summary", undefined)).toBe("Base summary");
    } finally {
      if (prev !== undefined) process.env.NEXT_PUBLIC_APP_URL = prev;
    }
  });

  it("includes the OpenTelemetry Trace ID in Check Run details when traceId is provided (#3208)", async () => {
    const prev = process.env.NEXT_PUBLIC_APP_URL;
    process.env.NEXT_PUBLIC_APP_URL = "https://secureflow.example.com";
    const sampleTraceId = "4bf92f3577b34da6a3ce929d0e0e4736";
    try {
      const o = mk(777);
      await postScanCheckRun(o, {
        ...base,
        decision: "PASS",
        scanResultId: "scan-traced",
        traceId: sampleTraceId,
      });
      const summary = o.rest.checks.create.mock.calls[0][0].output.summary as string;
      expect(summary).toContain(`Trace ID: \`${sampleTraceId}\``);
      expect(summary).toContain("https://secureflow.example.com/dashboard/scans/scan-traced");

      const queuedOnly = await postQueuedCheckRun(o, {
        owner: "o",
        repo: "r",
        headSha: "abc",
        traceId: sampleTraceId,
      });
      expect(queuedOnly).toBeDefined();
      const queuedSummary = o.rest.checks.create.mock.calls[1][0].output.summary as string;
      expect(queuedSummary).toContain(`Trace ID: \`${sampleTraceId}\``);
    } finally {
      if (prev === undefined) delete process.env.NEXT_PUBLIC_APP_URL;
      else process.env.NEXT_PUBLIC_APP_URL = prev;
    }
  });

  it("forwards requested_actions on postScanCheckRun when actions are supplied (#3273)", async () => {
    const o = mk(555);
    await postScanCheckRun(o, {
      ...base,
      decision: "BLOCKED",
      actions: [
        {
          label: "Dismiss findings",
          description: "Dismiss open PR findings",
          identifier: "dismiss_findings",
        },
      ],
    });
    expect(o.rest.checks.create.mock.calls[0][0].actions).toHaveLength(1);
    expect(o.rest.checks.create.mock.calls[0][0].actions[0].identifier).toBe("dismiss_findings");
  });
});
