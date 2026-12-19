import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  MAX_PR_COMMENT_BYTES,
  renderScanReportSummary,
  type ScanReportFinding,
} from "./scan-report";
import {
  ANNOTATION_BATCH_SIZE,
  MAX_CHECK_RUN_SUMMARY_CHARS,
  MAX_CHECK_RUN_TITLE_CHARS,
  buildErrorCheckRunOutput,
  buildScanCheckRunOutput,
} from "@/lib/scanner/check-run";
import {
  PR_COMMENT_AND_CHECK_RUN_SCENARIOS,
  SNAPSHOT_FIXED_COMMIT,
  SNAPSHOT_FIXED_TIME,
} from "./pr-comment-check-run.scenarios";

const SNAPSHOT_DIR = path.resolve(__dirname, "__snapshots__/pr-comment-check-run");
const snap = (name: string) => path.join(SNAPSHOT_DIR, name);

describe("PR comment and check-run snapshot suite (#2140)", () => {
  const prevAppUrl = process.env.NEXT_PUBLIC_APP_URL;
  beforeAll(() => {
    process.env.NEXT_PUBLIC_APP_URL = "";
  });
  afterAll(() => {
    if (prevAppUrl === undefined) {
      delete process.env.NEXT_PUBLIC_APP_URL;
    } else {
      process.env.NEXT_PUBLIC_APP_URL = prevAppUrl;
    }
  });

  it("matches reviewed snapshot for clean scan", async () => {
    const { comment, checkRun } = PR_COMMENT_AND_CHECK_RUN_SCENARIOS.buildCleanScan();
    await expect(comment).toMatchFileSnapshot(snap("pr-comment-clean-scan.snap.md"));
    await expect(JSON.stringify(checkRun, null, 2) + "\n").toMatchFileSnapshot(
      snap("check-run-clean-scan.snap.json"),
    );
  });

  it("matches reviewed snapshot for findings of every severity", async () => {
    const { comment, checkRun } = PR_COMMENT_AND_CHECK_RUN_SCENARIOS.buildAllSeverities();
    await expect(comment).toMatchFileSnapshot(snap("pr-comment-all-severities.snap.md"));
    await expect(JSON.stringify(checkRun, null, 2) + "\n").toMatchFileSnapshot(
      snap("check-run-all-severities.snap.json"),
    );
  });

  it("matches reviewed snapshot for compact PR comment format (#2540)", async () => {
    const { compactComment } = PR_COMMENT_AND_CHECK_RUN_SCENARIOS.buildAllSeverities();
    await expect(compactComment).toMatchFileSnapshot(
      snap("pr-comment-compact-all-severities.snap.md"),
    );
  });

  it("matches snapshots when decorative severity emoji are omitted and preserves order and counts (#2909)", async () => {
    const { comment, compactComment, checkRun } =
      PR_COMMENT_AND_CHECK_RUN_SCENARIOS.buildAllSeveritiesPlainText();

    await expect(comment).toMatchFileSnapshot(snap("pr-comment-no-emoji.snap.md"));
    await expect(compactComment).toMatchFileSnapshot(snap("pr-comment-compact-no-emoji.snap.md"));
    await expect(JSON.stringify(checkRun, null, 2) + "\n").toMatchFileSnapshot(
      snap("check-run-no-emoji.snap.json"),
    );

    for (const output of [comment, checkRun.summary]) {
      for (const glyph of ["🔴", "🟠", "🟡", "🔵", "⚪"]) {
        expect(output).not.toContain(glyph);
      }
      const critIdx = output.indexOf("CRITICAL");
      const highIdx = output.indexOf("HIGH");
      const medIdx = output.indexOf("MEDIUM");
      const lowIdx = output.indexOf("LOW");
      expect(critIdx).toBeGreaterThan(-1);
      expect(highIdx).toBeGreaterThan(critIdx);
      expect(medIdx).toBeGreaterThan(highIdx);
      expect(lowIdx).toBeGreaterThan(medIdx);
    }

    // Check Run summary finding lines still precede lower-severity findings in strict order
    const summaryStart = checkRun.summary.indexOf("### Findings Summary (4)");
    expect(summaryStart).toBeGreaterThan(-1);
    const findingsBody = checkRun.summary.slice(summaryStart);
    expect(findingsBody.indexOf("- CRITICAL |")).toBeGreaterThan(-1);
    expect(findingsBody.indexOf("- HIGH |")).toBeGreaterThan(findingsBody.indexOf("- CRITICAL |"));
    expect(findingsBody.indexOf("- MEDIUM |")).toBeGreaterThan(findingsBody.indexOf("- HIGH |"));
    expect(findingsBody.indexOf("- LOW |")).toBeGreaterThan(findingsBody.indexOf("- MEDIUM |"));
  });

  it("never includes code snippets in compact comment format (#2540)", () => {
    const comment = renderScanReportSummary({
      commentFormat: "compact",
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
      totalFindings: 2,
      inlineCount: 1,
      findings: [
        {
          id: "f-sql",
          severity: "HIGH",
          type: "SQL Injection",
          fileLocation: "src/db/users.ts",
          explanation:
            "Interpolated query:\n```ts\ndb.query('SELECT * FROM users WHERE id=' + id);\n```",
          remediation:
            "Use prepared queries:\n```ts\ndb.query('SELECT * FROM users WHERE id = $1', [id]);\n```",
          patchNote: "```diff\n- db.query(raw)\n+ db.query(safe)\n```",
        },
        {
          id: "f-low",
          severity: "LOW",
          type: "Logging",
          fileLocation: "src/app.ts",
          explanation: "Debug log output",
          remediation: "Trim debug output",
        },
      ],
    });

    expect(comment).not.toContain("```");
    expect(comment).not.toContain("SELECT * FROM users");
    expect(comment).not.toContain("View Remediation Suggestions");
    expect(comment).toContain("| 🟠 High | 1 |");
    expect(comment).toContain("| 🔵 Low | 1 |");
    expect(comment).toContain("**Top finding:**");
    expect(comment).toContain("[View Full Report in Dashboard](/dashboard/findings)");
  });

  it("matches reviewed snapshot for blocked gate decision", async () => {
    const { comment, checkRun } = PR_COMMENT_AND_CHECK_RUN_SCENARIOS.buildBlocked();
    await expect(comment).toMatchFileSnapshot(snap("pr-comment-blocked.snap.md"));
    await expect(JSON.stringify(checkRun, null, 2) + "\n").toMatchFileSnapshot(
      snap("check-run-blocked.snap.json"),
    );
  });

  it("matches reviewed snapshot for partial scan with unscanned files", async () => {
    const { comment, checkRun } =
      PR_COMMENT_AND_CHECK_RUN_SCENARIOS.buildPartialWithUnscannedFiles();
    await expect(comment).toMatchFileSnapshot(snap("pr-comment-partial-unscanned.snap.md"));
    await expect(JSON.stringify(checkRun, null, 2) + "\n").toMatchFileSnapshot(
      snap("check-run-partial-unscanned.snap.json"),
    );
  });

  it("matches reviewed snapshot for skipped/suppressed scan paths", async () => {
    const { comment, zeroScanIgnoredComment, checkRunSkipped } =
      PR_COMMENT_AND_CHECK_RUN_SCENARIOS.buildSkippedByRule();
    await expect(comment).toMatchFileSnapshot(snap("pr-comment-skipped-by-rule.snap.md"));
    await expect(zeroScanIgnoredComment).toMatchFileSnapshot(
      snap("pr-comment-zero-scan-ignored.snap.md"),
    );
    await expect(JSON.stringify(checkRunSkipped, null, 2) + "\n").toMatchFileSnapshot(
      snap("check-run-skipped-by-rule.snap.json"),
    );
  });

  it("matches reviewed snapshot for break-glass overridden scan", async () => {
    const { comment, checkRun } = PR_COMMENT_AND_CHECK_RUN_SCENARIOS.buildOverridden();
    await expect(comment).toMatchFileSnapshot(snap("pr-comment-overridden.snap.md"));
    await expect(JSON.stringify(checkRun, null, 2) + "\n").toMatchFileSnapshot(
      snap("check-run-overridden.snap.json"),
    );
  });

  it("matches reviewed snapshot for error and cancelled check-run states", async () => {
    const { errorCheckRun, cancelledCheckRun } =
      PR_COMMENT_AND_CHECK_RUN_SCENARIOS.buildErrorAndCancelled();
    await expect(JSON.stringify(errorCheckRun, null, 2) + "\n").toMatchFileSnapshot(
      snap("check-run-error.snap.json"),
    );
    await expect(JSON.stringify(cancelledCheckRun, null, 2) + "\n").toMatchFileSnapshot(
      snap("check-run-cancelled.snap.json"),
    );
  });

  it("never leaks raw secret values or unmasked code snippets into PR comments or check-runs", () => {
    const rawAwsKey = "AKIA9988776655443322";
    const rawDbUri = "postgres://produser:SuperSecretDbPass99!@db.internal:5432/prod";
    const rawPassword = "VeryLongProductionPassword_998877!";
    const rawSnippet = `const db = "${rawDbUri}"; const aws = "${rawAwsKey}"; const api_password = "${rawPassword}";`;

    const comment = renderScanReportSummary({
      findings: [
        {
          severity: "CRITICAL",
          type: "Secret",
          fileLocation: "src/config/prod.ts",
          explanation: `Hardcoded credentials detected: ${rawAwsKey} and ${rawDbUri}`,
          remediation: `Move api_password = "${rawPassword}" out of source code.`,
          patchNote: `Remove ${rawAwsKey}`,
          ...({ codeSnippet: rawSnippet } as Record<string, unknown>),
        },
      ],
      totalFindings: 1,
      inlineCount: 0,
      override: {
        isOverridden: true,
        actor: "oncall",
        reason: `Testing override with ${rawAwsKey}`,
      },
    });

    const checkRun = buildScanCheckRunOutput({
      decision: "BLOCKED",
      findingsCount: 1,
      fileCount: 1,
      notice: `Notice referencing ${rawDbUri}`,
      findings: [
        {
          fileLocation: "src/config/prod.ts",
          lineStart: 12,
          severity: "CRITICAL",
          type: "Secret",
          description: `Credential exposed: ${rawAwsKey}`,
          codeSnippet: rawSnippet,
        },
      ],
    });

    const errorRun = buildErrorCheckRunOutput(`Failed parsing ${rawDbUri}`);

    const allOutputs = [comment, JSON.stringify(checkRun), JSON.stringify(errorRun)].join("\n");

    expect(allOutputs).not.toContain(rawAwsKey);
    expect(allOutputs).not.toContain("SuperSecretDbPass99!");
    expect(allOutputs).not.toContain(rawPassword);
    expect(allOutputs).not.toContain(rawSnippet);
  });

  it("keeps very large finding lists within GitHub PR comment and Check Run size limits", () => {
    const largeCount = 260;
    const largeFindings: ScanReportFinding[] = Array.from({ length: largeCount }, (_, idx) => ({
      id: `finding-${idx}`,
      severity: idx % 2 === 0 ? "HIGH" : "MEDIUM",
      type: "Insecure Pattern",
      fileLocation: `src/modules/module-${idx}/handler-${idx}.ts`,
      explanation:
        `Detailed explanation #${idx}: untrusted input reaches sensitive sink without validation or sanitization in handler-${idx}. `.repeat(
          2,
        ),
      remediation: `Apply strict allowlist validation in handler-${idx} before processing the request payload.`,
    }));

    const comment = renderScanReportSummary({
      findings: largeFindings,
      totalFindings: largeCount,
      inlineCount: 0,
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
    });

    expect(Buffer.byteLength(comment, "utf8")).toBeLessThanOrEqual(MAX_PR_COMMENT_BYTES);
    expect(comment).toContain("truncated");
    expect(comment).toContain("65,536-byte");

    const largeCheckFindings = largeFindings.map((f, idx) => ({
      fileLocation: f.fileLocation,
      lineStart: idx + 1,
      severity: f.severity,
      type: f.type,
      description: f.explanation,
    }));

    const checkRun = buildScanCheckRunOutput({
      decision: "BLOCKED",
      findingsCount: largeCount,
      fileCount: largeCount,
      isPartial: true,
      unscannedFiles: Array.from({ length: 1200 }, (_, idx) => ({
        filename: `packages/service-${idx}/dist/very-long-generated-bundle-file-name-${idx}.js`,
        reason: "Exceeded per-file size limit during security evaluation",
      })),
      overrideReason: "Emergency release ".repeat(40),
      isOverridden: true,
      findings: largeCheckFindings,
    });

    expect(checkRun.title.length).toBeLessThanOrEqual(MAX_CHECK_RUN_TITLE_CHARS);
    expect(checkRun.summary.length).toBeLessThanOrEqual(MAX_CHECK_RUN_SUMMARY_CHARS);
    expect(checkRun.annotationBatches.length).toBe(Math.ceil(largeCount / ANNOTATION_BATCH_SIZE));
    for (const batch of checkRun.annotationBatches) {
      expect(batch.length).toBeLessThanOrEqual(ANNOTATION_BATCH_SIZE);
    }
  });
});
