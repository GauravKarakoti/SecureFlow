import { verifyRulePackManifest, type HostRulePackPolicy, type RulePack } from "./manifest";
import { executeVerifiedRulePackInWorker } from "./sandbox-worker";

export interface RulePackTestCaseOutcome {
  name: string;
  passed: boolean;
  expectedCount: number;
  actualCount: number;
  expectedRuleIds?: string[];
  actualRuleIds: string[];
  elapsedMs: number;
  reason?: string;
}

export interface RulePackHarnessReport {
  packId: string;
  version: string;
  passed: boolean;
  totalTests: number;
  passedTests: number;
  failedTests: number;
  validationError?: string;
  results: RulePackTestCaseOutcome[];
}

/**
 * Author test harness: validates a RulePack manifest & permissions, then
 * executes every test case declared inside `pack.tests` inside the same
 * isolated worker sandbox used in production scans.
 */
export async function runRulePackTestHarness(
  rawPack: unknown,
  policy: HostRulePackPolicy = {},
): Promise<RulePackHarnessReport> {
  const verified = verifyRulePackManifest(rawPack, policy);
  if (!verified.ok) {
    return {
      packId: verified.packId,
      version: verified.version ?? "unknown",
      passed: false,
      totalTests: 0,
      passedTests: 0,
      failedTests: 1,
      validationError: `[${verified.code}] ${verified.error}`,
      results: [],
    };
  }

  const pack: RulePack = verified.pack;
  const results: RulePackTestCaseOutcome[] = [];

  for (const testCase of pack.tests) {
    const outcome = await executeVerifiedRulePackInWorker({
      pack,
      grantedPermissions: verified.grantedPermissions,
      files: testCase.files,
      repositoryId: `pack-test-${pack.metadata.id}`,
    });

    if (!outcome.ok) {
      results.push({
        name: testCase.name,
        passed: false,
        expectedCount: testCase.expectedCount,
        actualCount: 0,
        expectedRuleIds: testCase.expectedRuleIds,
        actualRuleIds: [],
        elapsedMs: outcome.report.elapsedMs,
        reason: `[${outcome.report.reason}] ${outcome.report.detail}`,
      });
      continue;
    }

    const actualRuleIds = outcome.findings
      .flatMap((f) => f.matchedSignatures ?? [])
      .filter(Boolean);
    const countMatches = outcome.findings.length === testCase.expectedCount;
    const rulesMatch =
      !testCase.expectedRuleIds ||
      testCase.expectedRuleIds.every((id) => actualRuleIds.includes(id));

    const passed = countMatches && rulesMatch;
    results.push({
      name: testCase.name,
      passed,
      expectedCount: testCase.expectedCount,
      actualCount: outcome.findings.length,
      expectedRuleIds: testCase.expectedRuleIds,
      actualRuleIds,
      elapsedMs: outcome.elapsedMs,
      ...(!passed
        ? {
            reason: !countMatches
              ? `Expected ${testCase.expectedCount} finding(s), got ${outcome.findings.length}`
              : `Missing expected rule ID(s): ${testCase.expectedRuleIds?.filter((id) => !actualRuleIds.includes(id)).join(", ")}`,
          }
        : {}),
    });
  }

  const passedTests = results.filter((r) => r.passed).length;
  const failedTests = results.length - passedTests;

  return {
    packId: pack.metadata.id,
    version: pack.metadata.version,
    passed: failedTests === 0,
    totalTests: results.length,
    passedTests,
    failedTests,
    results,
  };
}

export function formatRulePackHarnessReport(report: RulePackHarnessReport): string {
  const lines: string[] = [
    `Rule Pack Test Harness: ${report.packId}@${report.version}`,
    `Result: ${report.passed ? "PASS" : "FAIL"} (${report.passedTests}/${report.totalTests} passed)`,
  ];
  if (report.validationError) {
    lines.push(`Validation Error: ${report.validationError}`);
  }
  for (const r of report.results) {
    lines.push(
      `- [${r.passed ? "PASS" : "FAIL"}] ${r.name} (expected=${r.expectedCount}, actual=${r.actualCount}, ${r.elapsedMs}ms)${r.reason ? ` — ${r.reason}` : ""}`,
    );
  }
  return lines.join("\n");
}
