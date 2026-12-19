import {
  renderCleanScanComment,
  renderScanReportSummary,
  type ScanReportFinding,
} from "./scan-report";
import {
  buildCancelledCheckRunOutput,
  buildErrorCheckRunOutput,
  buildScanCheckRunOutput,
  buildSkippedCheckRunOutput,
} from "@/lib/scanner/check-run";
import { formatZeroScanComment } from "@/lib/scanner/zero-scan";

export const SNAPSHOT_FIXED_COMMIT = "0123456789abcdef0123456789abcdef01234567";
export const SNAPSHOT_FIXED_TIME = "2026-12-01T12:00:00.000Z";

export const PR_COMMENT_AND_CHECK_RUN_SCENARIOS = {
  buildCleanScan() {
    const comment = renderCleanScanComment({
      analyzedFilesCount: 14,
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
      defaultSkippedCount: 2,
    });
    const checkRun = buildScanCheckRunOutput({
      decision: "PASS",
      findingsCount: 0,
      fileCount: 14,
      findings: [],
    });
    return { comment, checkRun };
  },

  buildAllSeverities() {
    const findings: ScanReportFinding[] = [
      {
        id: "f-crit",
        severity: "CRITICAL",
        type: "Secret",
        fileLocation: "src/config/stripe.ts",
        explanation: "Live Stripe secret key committed in source configuration.",
        remediation: "Load the key from `process.env.STRIPE_SECRET_KEY` or your secret manager.",
        verifiedPatch: true,
      },
      {
        id: "f-high",
        severity: "HIGH",
        type: "SQL Injection",
        fileLocation: "src/db/users.ts",
        explanation: "Unsanitized user input interpolated into SQL query template.",
        remediation: "Use parameterized prepared statements.",
      },
      {
        id: "f-med",
        severity: "MEDIUM",
        type: "CORS Misconfiguration",
        fileLocation: "src/server.ts",
        explanation: "Wildcard CORS header combined with credentials enabled.",
        remediation: "Restrict `origin` to an explicit allowlist.",
      },
      {
        id: "f-low",
        severity: "LOW",
        type: "Cookie Flag",
        fileLocation: "src/auth/cookies.ts",
        explanation: "Session cookie lacks explicit `SameSite=Lax` attribute.",
        remediation: "Set `sameSite: 'lax'` on session cookies.",
      },
      {
        id: "f-none",
        severity: "NONE",
        type: "Informational Notice",
        fileLocation: "src/utils/logger.ts",
        explanation: "Structured debug logger traces non-sensitive request timing.",
        remediation: "No urgent change required.",
      },
    ];

    const comment = renderScanReportSummary({
      findings,
      totalFindings: findings.length,
      inlineCount: 0,
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
    });

    const compactComment = renderScanReportSummary({
      findings,
      totalFindings: findings.length,
      inlineCount: 0,
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
      commentFormat: "compact",
    });

    const checkRun = buildScanCheckRunOutput({
      decision: "BLOCKED",
      findingsCount: findings.length,
      fileCount: 5,
      findings: [
        {
          fileLocation: "src/config/stripe.ts",
          lineStart: 4,
          severity: "CRITICAL",
          type: "Secret",
          description: "Live Stripe secret key committed.",
        },
        {
          fileLocation: "src/db/users.ts",
          lineStart: 12,
          severity: "HIGH",
          type: "SQL Injection",
          description: "Unsanitized SQL query interpolation.",
        },
        {
          fileLocation: "src/server.ts",
          lineStart: 22,
          severity: "MEDIUM",
          type: "CORS Misconfiguration",
          description: "Permissive CORS origin.",
        },
        {
          fileLocation: "src/auth/cookies.ts",
          lineStart: 8,
          severity: "LOW",
          type: "Cookie Flag",
          description: "Missing SameSite attribute.",
        },
        {
          fileLocation: "src/utils/logger.ts",
          lineStart: 3,
          severity: "NONE",
          type: "Informational Notice",
          description: "Debug timing log.",
        },
      ],
    });

    return { comment, compactComment, checkRun };
  },

  buildAllSeveritiesPlainText() {
    const findings: ScanReportFinding[] = [
      {
        id: "f-low",
        severity: "LOW",
        type: "Cookie Flag",
        fileLocation: "src/auth/cookies.ts",
        explanation: "Session cookie lacks explicit `SameSite=Lax` attribute.",
        remediation: "Set `sameSite: 'lax'` on session cookies.",
      },
      {
        id: "f-crit",
        severity: "CRITICAL",
        type: "Secret",
        fileLocation: "src/config/stripe.ts",
        explanation: "Live Stripe secret key committed in source configuration.",
        remediation: "Load the key from `process.env.STRIPE_SECRET_KEY` or your secret manager.",
        verifiedPatch: true,
      },
      {
        id: "f-med",
        severity: "MEDIUM",
        type: "CORS Misconfiguration",
        fileLocation: "src/server.ts",
        explanation: "Wildcard CORS header combined with credentials enabled.",
        remediation: "Restrict `origin` to an explicit allowlist.",
      },
      {
        id: "f-high",
        severity: "HIGH",
        type: "SQL Injection",
        fileLocation: "src/db/users.ts",
        explanation: "Unsanitized user input interpolated into SQL query template.",
        remediation: "Use parameterized prepared statements.",
      },
    ];

    const comment = renderScanReportSummary({
      findings,
      totalFindings: findings.length,
      inlineCount: 0,
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
      includeEmoji: false,
    });

    const compactComment = renderScanReportSummary({
      findings,
      totalFindings: findings.length,
      inlineCount: 0,
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
      commentFormat: "compact",
      includeEmoji: false,
    });

    const checkRun = buildScanCheckRunOutput({
      decision: "BLOCKED",
      findingsCount: findings.length,
      fileCount: 4,
      includeEmoji: false,
      findings: [
        {
          fileLocation: "src/auth/cookies.ts",
          lineStart: 8,
          severity: "LOW",
          type: "Cookie Flag",
          description: "Missing SameSite attribute.",
        },
        {
          fileLocation: "src/config/stripe.ts",
          lineStart: 4,
          severity: "CRITICAL",
          type: "Secret",
          description: "Live Stripe secret key committed.",
        },
        {
          fileLocation: "src/server.ts",
          lineStart: 22,
          severity: "MEDIUM",
          type: "CORS Misconfiguration",
          description: "Permissive CORS origin.",
        },
        {
          fileLocation: "src/db/users.ts",
          lineStart: 12,
          severity: "HIGH",
          type: "SQL Injection",
          description: "Unsanitized SQL query interpolation.",
        },
      ],
    });

    return { comment, compactComment, checkRun };
  },

  buildBlocked() {
    const comment = renderScanReportSummary({
      findings: [
        {
          id: "f-block-1",
          severity: "CRITICAL",
          type: "Hardcoded Credential",
          fileLocation: "docker-compose.yml",
          explanation: "Default `admin/admin` database credential pair detected.",
          remediation:
            "Inject database credentials from environment variables or a secret manager.",
        },
      ],
      totalFindings: 1,
      inlineCount: 0,
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
    });

    const checkRun = buildScanCheckRunOutput({
      decision: "BLOCKED",
      findingsCount: 1,
      fileCount: 3,
      notice: "Gate: block on HIGH+, review on MEDIUM+ (from base branch)",
      findings: [
        {
          fileLocation: "docker-compose.yml",
          lineStart: 7,
          severity: "CRITICAL",
          type: "Hardcoded Credential",
          description: "Default admin/admin database credential pair detected.",
        },
      ],
    });

    return { comment, checkRun };
  },

  buildPartialWithUnscannedFiles() {
    const unscannedFiles = [
      { filename: "assets/bundle.min.js", reason: "File size exceeds 500 KB limit" },
      { filename: "src/generated/schema.ts", reason: "Scan time budget exceeded" },
    ];
    const coverageNotice =
      "⚠️ **Partial Scan Coverage**: Only 12 of 14 files were scanned before hitting limits.";

    const comment = renderScanReportSummary({
      findings: [
        {
          severity: "MEDIUM",
          type: "Open Redirect",
          fileLocation: "src/routes/callback.ts",
          explanation: "Redirect destination derived from unvalidated `next` query parameter.",
          remediation: "Validate redirect targets against an allowlist of relative paths.",
        },
      ],
      totalFindings: 1,
      inlineCount: 0,
      coverageNotice,
      unscannedFiles,
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
    });

    const checkRun = buildScanCheckRunOutput({
      decision: "REVIEW REQUIRED",
      findingsCount: 1,
      fileCount: 12,
      notice: coverageNotice,
      isPartial: true,
      unscannedFiles,
      findings: [
        {
          fileLocation: "src/routes/callback.ts",
          lineStart: 19,
          severity: "MEDIUM",
          type: "Open Redirect",
          description: "Unvalidated redirect target.",
        },
      ],
    });

    return { comment, checkRun };
  },

  buildSkippedByRule() {
    const comment = renderScanReportSummary({
      findings: [
        {
          severity: "LOW",
          type: "Weak Hash",
          fileLocation: "src/utils/checksum.ts",
          explanation: "MD5 digest used for file checksum comparison.",
          remediation: "Use SHA-256 via `crypto.createHash('sha256')`.",
        },
      ],
      totalFindings: 1,
      inlineCount: 0,
      previouslyDismissedCount: 2,
      ruleSuppressedCount: 3,
      defaultSkippedCount: 4,
      suppressedFindings: [
        {
          severity: "MEDIUM",
          type: "Insecure HTTP",
          fileLocation: "src/dev/mock-server.ts",
          line: 14,
          reason: "local development test server only",
          expires: "2027-01-01",
        },
      ],
      rejectedSuppressions: [
        {
          fileLocation: "src/payments/checkout.ts",
          line: 42,
          reason: "Inline suppression of CRITICAL findings requires an expiration date.",
        },
      ],
      expiredIgnoreRules: [
        {
          pattern: "legacy/auth.ts",
          expires: "2026-10-01",
          reason: "Temporary migration exception",
        },
      ],
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
    });

    const zeroScanIgnoredComment = formatZeroScanComment("all paths ignored", {
      commitSha: SNAPSHOT_FIXED_COMMIT,
      defaultSkippedNotice: "ℹ️ **5 files** skipped by default ignore patterns.",
    });

    const checkRunSkipped = buildSkippedCheckRunOutput(
      "PR skipped: authored by excluded bot `dependabot[bot]` in `.secureflow.json`.",
    );

    return { comment, zeroScanIgnoredComment, checkRunSkipped };
  },

  buildOverridden() {
    const comment = renderScanReportSummary({
      findings: [
        {
          severity: "CRITICAL",
          type: "Secret",
          fileLocation: "src/legacy/seed.ts",
          explanation: "Static fallback secret detected.",
          remediation: "Remove fallback literal and read from secret manager.",
        },
      ],
      totalFindings: 1,
      inlineCount: 0,
      commitSha: SNAPSHOT_FIXED_COMMIT,
      scanTime: SNAPSHOT_FIXED_TIME,
      override: {
        isOverridden: true,
        actor: "security-lead",
        reason: "Approved emergency hotfix for P0 incident #991",
        expiresAt: "2026-12-01T14:00:00.000Z",
      },
    });

    const checkRun = buildScanCheckRunOutput({
      decision: "PASS",
      findingsCount: 1,
      fileCount: 2,
      conclusion: "success",
      isOverridden: true,
      overrideActor: "security-lead",
      overrideReason: "Approved emergency hotfix for P0 incident #991",
      findings: [
        {
          fileLocation: "src/legacy/seed.ts",
          lineStart: 9,
          severity: "CRITICAL",
          type: "Secret",
          description: "Static fallback secret detected.",
        },
      ],
    });

    return { comment, checkRun };
  },

  buildErrorAndCancelled() {
    const errorCheckRun = buildErrorCheckRunOutput(
      "Upstream LLM provider timed out after 60000ms while analyzing diff.",
    );
    const cancelledCheckRun = buildCancelledCheckRunOutput();
    return { errorCheckRun, cancelledCheckRun };
  },
};
