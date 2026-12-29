import { describe, expect, it } from "vitest";
import { buildScanCheckRunOutput } from "./check-run";
import { renderScanReportSummary } from "@/lib/github/scan-report";
import {
  computeFindingRiskAssessment,
  formatRiskSignalsSummary,
  resolveFindingRiskAssessment,
  riskContextComplianceTags,
  scoreAndOrderFindings,
  sortFindingsByRisk,
} from "./finding-risk-score";

describe("Deterministic finding risk scoring (#3265)", () => {
  it("scores an unauthenticated public route higher than the same severity in test code", () => {
    const publicRouteFinding = {
      type: "SQL Injection",
      severity: "HIGH" as const,
      fileLocation: "src/app/api/orders/route.ts",
      codeSnippet: "export async function POST(req: Request) { return db.query(body.sql); }",
      lineStart: 12,
    };

    const testCodeFinding = {
      type: "SQL Injection",
      severity: "HIGH" as const,
      fileLocation: "src/app/api/orders/__tests__/route.test.ts",
      codeSnippet: "const sql = db.query(input);",
      lineStart: 8,
    };

    const publicAssessment = computeFindingRiskAssessment(publicRouteFinding);
    const testAssessment = computeFindingRiskAssessment(testCodeFinding);

    // Original severity stays unchanged
    expect(publicAssessment.severity).toBe("HIGH");
    expect(testAssessment.severity).toBe("HIGH");

    // Public unauthenticated route: 60 (HIGH) + 15 (public route) + 15 (no auth) = 90
    expect(publicAssessment.score).toBe(90);
    expect(publicAssessment.signals.map((s) => s.id)).toEqual([
      "SEVERITY_BASE",
      "PUBLIC_ROUTE_EXPOSURE",
      "MISSING_AUTH_MIDDLEWARE",
    ]);

    // Test path: 60 (HIGH) - 25 (test/example path) = 35
    expect(testAssessment.score).toBe(35);
    expect(testAssessment.signals.map((s) => s.id)).toEqual([
      "SEVERITY_BASE",
      "TEST_OR_EXAMPLE_PATH",
    ]);
    expect(publicAssessment.score).toBeGreaterThan(testAssessment.score);
  });

  it("lowers route risk when deterministic auth middleware is present", () => {
    const authedRoute = computeFindingRiskAssessment(
      {
        type: "XSS",
        severity: "MEDIUM",
        fileLocation: "src/routes/profile.ts",
        codeSnippet: "res.send(req.body.bio);",
        lineStart: 18,
      },
      {
        changedFiles: [
          {
            filename: "src/routes/profile.ts",
            content: [
              'import { requireAuth } from "../middleware/auth";',
              "router.post('/profile', requireAuth, async (req, res) => {",
              "  res.send(req.body.bio);",
              "});",
            ].join("\n"),
          },
        ],
      },
    );

    // 40 (MEDIUM) + 15 (public route) - 10 (auth middleware present) = 45
    expect(authedRoute.score).toBe(45);
    expect(authedRoute.signals.map((s) => s.id)).toEqual([
      "SEVERITY_BASE",
      "PUBLIC_ROUTE_EXPOSURE",
      "AUTH_MIDDLEWARE_PRESENT",
    ]);
  });

  it("boosts findings that are dependencies of changed source code or changed manifest imports", () => {
    const helperAssessment = computeFindingRiskAssessment(
      {
        type: "Command Injection",
        severity: "MEDIUM",
        fileLocation: "src/lib/shell-runner.ts",
        codeSnippet: "exec(cmd);",
        lineStart: 5,
      },
      {
        changedFiles: [
          {
            filename: "src/services/deploy.ts",
            patch:
              '@@ -0,0 +1,2 @@\n+import { runShell } from "../lib/shell-runner";\n+export const go = () => runShell();',
          },
        ],
      },
    );

    expect(helperAssessment.score).toBe(50);
    expect(helperAssessment.signals.map((s) => s.id)).toContain("CHANGED_CODE_DEPENDENCY");

    const lockfileAssessment = computeFindingRiskAssessment(
      {
        type: "Vulnerability",
        severity: "HIGH",
        fileLocation: "package-lock.json",
        description: "Known vulnerability in lodash 4.17.20 (CVE-2021-23337)",
        packageName: "lodash",
      },
      {
        changedFiles: [
          {
            filename: "src/utils/merge.ts",
            patch: '@@ -0,0 +1,2 @@\n+import merge from "lodash/merge";',
          },
        ],
      },
    );

    // 60 (HIGH) + 10 (changed code dependency) = 70
    expect(lockfileAssessment.score).toBe(70);
    expect(lockfileAssessment.signals.map((s) => s.id)).toContain("CHANGED_CODE_DEPENDENCY");
  });

  it("clamps scores within [0, 100] and recognizes Python/Go/example paths", () => {
    const criticalExposed = computeFindingRiskAssessment({
      type: "Missing Auth",
      severity: "CRITICAL",
      fileLocation: "app/routes/admin.py",
      matchedSignatures: ["SEC_ROUTE_MISSING_AUTH_PYTHON"],
      codeSnippet: "@app.post('/admin/wipe')\ndef wipe(): pass",
    });
    expect(criticalExposed.score).toBe(100);

    const lowExample = computeFindingRiskAssessment({
      type: "Hardcoded Password",
      severity: "LOW",
      fileLocation: "examples/quickstart/config.ts",
      codeSnippet: "const password = 'demo';",
    });
    expect(lowExample.score).toBe(0);
    expect(lowExample.signals.map((s) => s.id)).toContain("TEST_OR_EXAMPLE_PATH");
  });

  it("orders findings stably by risk score then original severity, shadow status, path, line, type", () => {
    const a = {
      type: "SQLi",
      severity: "MEDIUM" as const,
      fileLocation: "src/app/api/pay/route.ts",
      codeSnippet: "export async function POST(req: Request) { return db.raw(req); }",
      lineStart: 20,
      fingerprint: "fp-a",
    }; // 40 + 15 + 15 = 70
    const b = {
      type: "Leak",
      severity: "HIGH" as const,
      fileLocation: "src/utils/__tests__/helper.test.ts",
      codeSnippet: "const key = 'test';",
      lineStart: 5,
      fingerprint: "fp-b",
    }; // 60 - 25 = 35
    const c = {
      type: "XSS",
      severity: "HIGH" as const,
      fileLocation: "src/z-lib/render.ts",
      codeSnippet: "innerHTML = html;",
      lineStart: 10,
      fingerprint: "fp-c",
    }; // 60
    const d = {
      type: "CSRF",
      severity: "HIGH" as const,
      fileLocation: "src/a-lib/form.ts",
      codeSnippet: "app.use(form);",
      lineStart: 4,
      fingerprint: "fp-d",
    }; // 60

    const forward = scoreAndOrderFindings([b, c, d, a]);
    const reversed = scoreAndOrderFindings([a, d, c, b]);

    expect(forward.map((f) => f.fingerprint)).toEqual(["fp-a", "fp-d", "fp-c", "fp-b"]);
    expect(reversed.map((f) => f.fingerprint)).toEqual(["fp-a", "fp-d", "fp-c", "fp-b"]);
    expect(forward.map((f) => f.severity)).toEqual(["MEDIUM", "HIGH", "HIGH", "HIGH"]);
    expect(forward.map((f) => f.riskScore)).toEqual([70, 60, 60, 35]);

    // Tie-break preserving original order when tuples are identical
    const tie1 = {
      type: "Same",
      severity: "MEDIUM" as const,
      fileLocation: "src/x.ts",
      lineStart: 1,
      riskScore: 40,
      tag: "first",
    };
    const tie2 = {
      type: "Same",
      severity: "MEDIUM" as const,
      fileLocation: "src/x.ts",
      lineStart: 1,
      riskScore: 40,
      tag: "second",
    };
    expect(sortFindingsByRisk([tie1, tie2]).map((f) => f.tag)).toEqual(["first", "second"]);
  });

  it("formats contributing signals and preserves persisted risk-ctx compliance tags", () => {
    const assessed = computeFindingRiskAssessment(
      {
        type: "SSRF",
        severity: "HIGH",
        fileLocation: "src/lib/fetcher.ts",
      },
      {
        changedFiles: [
          {
            filename: "src/app/api/proxy/route.ts",
            patch: '@@ -1 +1 @@\n+import { fetchUrl } from "@/lib/fetcher";',
          },
        ],
      },
    );

    const summary = formatRiskSignalsSummary(assessed.signals);
    expect(summary).toContain("+10 changed dependency");

    const ctxTags = riskContextComplianceTags(assessed.signals);
    expect(ctxTags).toEqual(["risk-ctx:CHANGED_CODE_DEPENDENCY"]);

    const resolvedFromDb = resolveFindingRiskAssessment({
      type: "SSRF",
      severity: "HIGH",
      fileLocation: "src/lib/fetcher.ts",
      complianceTags: ctxTags,
    });
    expect(resolvedFromDb.score).toBe(70);
  });

  it("renders score, signals, and risk ordering in Check Runs and PR comments while keeping severity visible", () => {
    const scored = scoreAndOrderFindings([
      {
        id: "f-test",
        type: "SQL Injection",
        severity: "HIGH" as const,
        description: "Test fixture query",
        explanation: "Test fixture query",
        remediation: "Use parameterized query.",
        fileLocation: "tests/sqli.test.ts",
        lineStart: 4,
        codeSnippet: "db.query(raw)",
      },
      {
        id: "f-route",
        type: "SQL Injection",
        severity: "HIGH" as const,
        description: "Public endpoint query",
        explanation: "Public endpoint query",
        remediation: "Authenticate and parameterize.",
        fileLocation: "src/app/api/users/route.ts",
        lineStart: 10,
        codeSnippet: "export async function POST(req: Request) { return db.query(req); }",
      },
    ]);

    const checkRun = buildScanCheckRunOutput({
      decision: "REVIEW REQUIRED",
      findingsCount: scored.length,
      fileCount: 2,
      findings: scored,
    });

    expect(checkRun.annotationBatches[0]?.[0]?.path).toBe("src/app/api/users/route.ts");
    expect(checkRun.annotationBatches[0]?.[0]?.message).toContain("Risk Score: 90/100");
    expect(checkRun.annotationBatches[0]?.[0]?.message).toContain("public route");
    expect(checkRun.summary).toContain("Risk 90/100");
    expect(checkRun.summary).toContain("Risk 35/100");
    expect(checkRun.summary.indexOf("src/app/api/users/route.ts")).toBeLessThan(
      checkRun.summary.indexOf("tests/sqli.test.ts"),
    );

    const prComment = renderScanReportSummary({
      findings: scored,
      totalFindings: scored.length,
      inlineCount: 0,
    });
    expect(prComment).toContain("HIGH");
    expect(prComment).toContain("**Risk Score:** 90/100");
    expect(prComment).toContain("+15 public route, +15 no auth guard");
    expect(prComment.indexOf("src/app/api/users/route.ts")).toBeLessThan(
      prComment.indexOf("tests/sqli.test.ts"),
    );
  });
});
