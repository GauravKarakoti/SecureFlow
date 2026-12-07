import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  DEFAULT_PR_COMMENT_FORMAT,
  normalizePrCommentFormat,
  renderCleanScanComment,
  renderScanReportSummary,
} from "./scan-report";
import {
  PR_COMMENT_AND_CHECK_RUN_SCENARIOS,
  SNAPSHOT_FIXED_COMMIT,
  SNAPSHOT_FIXED_TIME,
} from "./pr-comment-check-run.scenarios";

const SNAPSHOT_DIR = path.resolve(__dirname, "__snapshots__/pr-comment-check-run");

describe("PR comment format rendering and snapshots (#2540)", () => {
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

  it("defaults to detailed format for undefined or unrecognized values", () => {
    expect(DEFAULT_PR_COMMENT_FORMAT).toBe("detailed");
    expect(normalizePrCommentFormat(undefined)).toBe("detailed");
    expect(normalizePrCommentFormat(null)).toBe("detailed");
    expect(normalizePrCommentFormat("verbose")).toBe("detailed");
    expect(normalizePrCommentFormat("COMPACT")).toBe("compact");
  });

  it("snapshots both detailed and compact comment formats for the same findings", async () => {
    const detailedClean = renderCleanScanComment({
      analyzedFilesCount: 14,
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
      defaultSkippedCount: 2,
    });
    const { comment: detailedAllSeverities, compactComment } =
      PR_COMMENT_AND_CHECK_RUN_SCENARIOS.buildAllSeverities();

    // Detailed stays default and matches reviewed detailed clean-scan snapshot
    await expect(detailedClean).toMatchFileSnapshot(
      path.join(SNAPSHOT_DIR, "pr-comment-clean-scan.snap.md"),
    );

    // Compact matches reviewed compact snapshot and omits per-finding detail sections
    await expect(compactComment).toMatchFileSnapshot(
      path.join(SNAPSHOT_DIR, "pr-comment-compact-all-severities.snap.md"),
    );

    // Detailed includes remediation disclosures whereas compact does not
    expect(detailedAllSeverities).toContain("View Remediation Suggestions");
    expect(compactComment).not.toContain("View Remediation Suggestions");
    expect(compactComment.length).toBeLessThan(detailedAllSeverities.length);
  });

  it("never includes code snippets, diff blocks, or remediation code in compact mode", () => {
    const compact = renderScanReportSummary({
      commentFormat: "compact",
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
      totalFindings: 3,
      inlineCount: 2,
      findings: [
        {
          id: "f-crit",
          severity: "CRITICAL",
          type: "Command Injection",
          fileLocation: "src/exec.ts",
          explanation: "Shell execution:\n```js\nexec(`rm -rf ${userInput}`)\n```",
          remediation: "Use `execFile`:\n```js\nexecFile('ls', [safeArg])\n```",
          patchNote: "```diff\n- exec(cmd)\n+ execFile(cmd)\n```",
        },
        {
          id: "f-med-1",
          severity: "MEDIUM",
          type: "Weak TLS",
          fileLocation: "src/tls.ts",
          explanation: "TLS 1.0 allowed",
        },
        {
          id: "f-med-2",
          severity: "MEDIUM",
          type: "Open Redirect",
          fileLocation: "src/auth/redirect.ts",
          explanation: "Unvalidated redirect target",
        },
      ],
    });

    expect(compact).not.toContain("```");
    expect(compact).not.toContain("exec(`rm -rf");
    expect(compact).not.toContain("execFile");
    expect(compact).not.toContain("View Remediation Suggestions");
    expect(compact).toContain("| 🔴 Critical | 1 |");
    expect(compact).toContain("| 🟡 Medium | 2 |");
    expect(compact).toContain(
      "**Top finding:** 🔴 CRITICAL — **Command Injection** in `src/exec.ts` ([View Finding](/dashboard/findings/f-crit))",
    );
    expect(compact).toContain("🔗 [View Full Report in Dashboard](/dashboard/findings)");
  });

  it("includes dashboard link on compact clean scan without adding code snippets", () => {
    const cleanCompact = renderCleanScanComment({
      analyzedFilesCount: 7,
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
      commentFormat: "compact",
    });

    expect(cleanCompact).toContain("No vulnerabilities found in the **7** analyzed files.");
    expect(cleanCompact).toContain("🔗 [View Full Report in Dashboard](/dashboard/findings)");
    expect(cleanCompact).not.toContain("```");
  });

  it("keeps detailed format unchanged when commentFormat is omitted", () => {
    const omitted = renderScanReportSummary({
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
      totalFindings: 1,
      inlineCount: 0,
      findings: [
        {
          id: "f-1",
          severity: "HIGH",
          type: "XSS",
          fileLocation: "src/ui.tsx",
          explanation: "Unescaped HTML string.",
          remediation: "Sanitize output.",
        },
      ],
    });
    const explicitDetailed = renderScanReportSummary({
      commentFormat: "detailed",
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
      totalFindings: 1,
      inlineCount: 0,
      findings: [
        {
          id: "f-1",
          severity: "HIGH",
          type: "XSS",
          fileLocation: "src/ui.tsx",
          explanation: "Unescaped HTML string.",
          remediation: "Sanitize output.",
        },
      ],
    });

    expect(omitted).toBe(explicitDetailed);
  });
});
