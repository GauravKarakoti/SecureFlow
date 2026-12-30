#!/usr/bin/env tsx
/**
 * SecureFlow Rule Pack Author Test Harness (#3270)
 *
 * Validates a rule pack manifest, permission declarations, optional signature/version
 * pin, and executes every declared test case in an isolated worker_threads + V8 VM
 * sandbox with no filesystem, network, or environment access.
 *
 * Usage:
 *   npm run pack:test -- examples/rule-packs/http-hardening-pack/pack.json
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  formatRulePackHarnessReport,
  runRulePackTestHarness,
} from "../src/lib/rule-packs/test-harness";

export async function runTestRulePackCli(argv: string[] = process.argv.slice(2)): Promise<number> {
  const targetArg =
    argv.find((a) => !a.startsWith("-")) ?? "examples/rule-packs/http-hardening-pack/pack.json";
  const resolved = path.resolve(process.cwd(), targetArg);
  if (!fs.existsSync(resolved)) {
    console.error(`Rule pack file not found: ${resolved}`);
    return 1;
  }

  const rawPack = JSON.parse(fs.readFileSync(resolved, "utf8")) as unknown;
  const lockedMode = argv.includes("--locked");
  const report = await runRulePackTestHarness(rawPack, { lockedMode });
  console.log(formatRulePackHarnessReport(report));
  return report.passed ? 0 : 1;
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
) {
  runTestRulePackCli()
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error("Fatal error running rule pack test harness:", err);
      process.exit(1);
    });
}
