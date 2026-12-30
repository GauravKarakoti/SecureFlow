import { describe, expect, it } from "vitest";
import { buildSafeCorpusFileChanges } from "./safe-corpus";
import {
  LOG_FILE_RULE_IDS,
  inspectLogFiles,
  isLogOrDebugFile,
  runLogFileSecurityRules,
} from "./log-file-rules";

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Committed Log & Debug File Secret Scanner (#2998)", () => {
  it("recognizes *.log and common package manager debug logs", () => {
    expect(isLogOrDebugFile("server.log")).toBe(true);
    expect(isLogOrDebugFile("logs/requests.log")).toBe(true);
    expect(isLogOrDebugFile("npm-debug.log")).toBe(true);
    expect(isLogOrDebugFile("npm-debug.log.1")).toBe(true);
    expect(isLogOrDebugFile("yarn-error.log")).toBe(true);
    expect(isLogOrDebugFile("pip-log.txt")).toBe(true);
    expect(isLogOrDebugFile("src/logger.ts")).toBe(false);
    expect(isLogOrDebugFile("README.md")).toBe(false);
  });

  it("flags bearer tokens in committed .log files with exact line numbers, masking, and .gitignore guidance", () => {
    const logContent = [
      "[2026-12-20T10:00:00Z] INFO Server listening on port 3000",
      "[2026-12-20T10:00:01Z] DEBUG Request headers:",
      "Authorization: Bearer super_secret_prod_bearer_token_987654321",
      "[2026-12-20T10:00:02Z] INFO Completed 200 OK",
    ].join("\n");

    const result = inspectLogFiles([
      { filename: "debug/app.log", patch: toAddedPatch(logContent) },
    ]);

    expect(result.skippedLogs).toEqual([]);
    expect(result.findings).toHaveLength(1);

    const finding = result.findings[0]!;
    expect(finding.fileLocation).toBe("debug/app.log");
    expect(finding.lineStart).toBe(3);
    expect(finding.matchedSignatures).toContain(LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE);
    expect(finding.remediation).toContain(".gitignore");
    expect(finding.remediation).toContain("*.log");
    expect(JSON.stringify(finding)).not.toContain("super_secret_prod_bearer_token_987654321");
  });

  it("flags cookies, connection strings, and API keys in npm-debug.log and yarn-error.log", () => {
    const npmDebug = [
      "0 info it worked if it ends with ok",
      "1 verbose cli [ 'node', 'npm', 'publish' ]",
      "2 http request Cookie: session_id=s3cr3tSess10nValu3XyZ99; HttpOnly",
      "3 verbose stack Error: connect failed postgres://dbadmin:Sup3rPass123!@pg.internal:5432/prod",
    ].join("\n");

    const yarnError = [
      "Arguments:",
      "  /usr/bin/node /usr/bin/yarn",
      "Trace:",
      '  "authorization": "Token gh_live_secret_token_abcdef12345678"',
      "  Server=db.internal;Database=app;User Id=svc;Password=AnotherRawPassword99;",
    ].join("\n");

    const result = inspectLogFiles([
      { filename: "npm-debug.log", patch: toAddedPatch(npmDebug) },
      { filename: "yarn-error.log", patch: toAddedPatch(yarnError) },
    ]);

    expect(result.findings).toHaveLength(4);
    expect(result.findings[0]!.lineStart).toBe(3);
    expect(result.findings[1]!.lineStart).toBe(4);
    expect(result.findings[2]!.lineStart).toBe(4);
    expect(result.findings[3]!.lineStart).toBe(5);

    for (const f of result.findings) {
      expect(f.remediation).toContain(".gitignore");
    }
    const serialized = JSON.stringify(result.findings);
    expect(serialized).not.toContain("Sup3rPass123!");
    expect(serialized).not.toContain("s3cr3tSess10nValu3XyZ99");
    expect(serialized).not.toContain("AnotherRawPassword99");
    expect(serialized).not.toContain("gh_live_secret_token_abcdef12345678");
  });

  it("produces zero findings for clean log files or already redacted logs", () => {
    const cleanLog = [
      "[2026-12-20T10:00:00Z] INFO Healthcheck passed",
      "Authorization: Bearer [REDACTED]",
      "Cookie: session=[MASKED]; Path=/; HttpOnly",
      "200 GET /api/status 12ms",
    ].join("\n");

    const result = inspectLogFiles([
      { filename: "logs/clean.log", patch: toAddedPatch(cleanLog) },
      { filename: "npm-debug.log", patch: toAddedPatch("0 info ok\n1 info finished\n") },
    ]);

    expect(result.findings).toEqual([]);
    expect(result.skippedLogs).toEqual([]);
  });

  it("samples oversized log files within size cap and emits a skipped notice", () => {
    const header = "Authorization: Bearer head_live_secret_token_abc987654\n";
    const fillerLine = "[2026-12-20T10:00:00Z] INFO normal request completed in 5ms\n";
    const largeContent = header + fillerLine.repeat(400) + fillerLine;

    const result = inspectLogFiles(
      [{ filename: "logs/huge-production.log", patch: "", content: largeContent }],
      {
        maxLogBytes: 2048,
        maxSampleLines: 40,
      },
    );

    expect(result.skippedLogs).toHaveLength(1);
    const skip = result.skippedLogs[0]!;
    expect(skip.filename).toBe("logs/huge-production.log");
    expect(skip.reason).toBe("sampled-oversized-log");
    expect(skip.skippedLines).toBeGreaterThan(0);
    expect(skip.skippedBytes).toBeGreaterThan(0);
    expect(skip.notice).toContain("sampled head and tail");

    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.lineStart).toBe(1);
    expect(result.findings[0]!.remediation).toContain(skip.notice);
  });

  it("respects disabled options and produces zero false positives on safe corpus", () => {
    const log = "Authorization: Bearer prod_token_abc1234567890";
    expect(
      runLogFileSecurityRules([{ filename: "app.log", patch: toAddedPatch(log) }], {
        enabled: false,
      }),
    ).toEqual([]);
    expect(
      runLogFileSecurityRules([{ filename: "app.log", patch: toAddedPatch(log) }], {
        disabledRules: [LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE],
      }),
    ).toEqual([]);
    expect(runLogFileSecurityRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
