/**
 * SecureFlow CLI Deterministic Rules Command (#2908)
 *
 * Implements `secureflow rules list [--json]` generated directly from the
 * canonical `DETERMINISTIC_RULE_REGISTRY` contract so users can inspect every
 * registered rule's ID, CWE ("none" when unmapped), default severity,
 * supported languages/frameworks, and `.secureflow.json` disable keys.
 */

import {
  NO_CWE_VALUE,
  buildRulesListJsonPayload,
  getRegisteredRules,
  type RuleRegistryEntry,
  type RuleSeverity,
} from "./contracts/index.js";

export interface RulesFilterOptions {
  severity?: string;
  family?: string;
  language?: string;
}

export interface RulesCommandResult {
  exitCode: number;
  output: string;
}

const VALID_SEVERITIES = new Set<RuleSeverity>(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);

/**
 * Filters registered rules deterministically by severity, family, or language.
 */
export function filterRegisteredRules(
  options: RulesFilterOptions = {},
  rules: readonly RuleRegistryEntry[] = getRegisteredRules(),
): RuleRegistryEntry[] {
  const targetSeverity = options.severity?.trim().toUpperCase();
  const targetFamily = options.family?.trim().toLowerCase();
  const targetLanguage = options.language?.trim().toLowerCase();

  return rules.filter((rule) => {
    if (targetSeverity && rule.defaultSeverity.toUpperCase() !== targetSeverity) {
      return false;
    }
    if (targetFamily && rule.family.toLowerCase() !== targetFamily) {
      return false;
    }
    if (targetLanguage && !rule.languages.some((lang) => lang.toLowerCase() === targetLanguage)) {
      return false;
    }
    return true;
  });
}

/**
 * Formats registered deterministic rules into a stable human-readable table.
 */
export function formatRulesListTable(
  rules: readonly RuleRegistryEntry[] = getRegisteredRules(),
): string {
  if (rules.length === 0) {
    return "No deterministic rules matched the specified filters.\n";
  }

  const rows = rules.map((rule) => ({
    id: rule.id,
    cwe: rule.cwe && rule.cwe.trim().length > 0 ? rule.cwe : NO_CWE_VALUE,
    severity: rule.defaultSeverity,
    languages: rule.languages.join(", "),
    disableKeys: rule.disableKeys.join(" | "),
  }));

  const idWidth = Math.max("RULE ID".length, ...rows.map((r) => r.id.length));
  const cweWidth = Math.max("CWE".length, ...rows.map((r) => r.cwe.length));
  const sevWidth = Math.max("SEVERITY".length, ...rows.map((r) => r.severity.length));
  const langWidth = Math.max(
    "LANGUAGES / FRAMEWORKS".length,
    ...rows.map((r) => r.languages.length),
  );
  const keyWidth = Math.max(
    "DISABLE KEYS (.secureflow.json)".length,
    ...rows.map((r) => r.disableKeys.length),
  );

  const header = [
    "RULE ID".padEnd(idWidth),
    "CWE".padEnd(cweWidth),
    "SEVERITY".padEnd(sevWidth),
    "LANGUAGES / FRAMEWORKS".padEnd(langWidth),
    "DISABLE KEYS (.secureflow.json)",
  ].join("  ");

  const separator = [
    "-".repeat(idWidth),
    "-".repeat(cweWidth),
    "-".repeat(sevWidth),
    "-".repeat(langWidth),
    "-".repeat(keyWidth),
  ].join("  ");

  const body = rows.map((row) =>
    [
      row.id.padEnd(idWidth),
      row.cwe.padEnd(cweWidth),
      row.severity.padEnd(sevWidth),
      row.languages.padEnd(langWidth),
      row.disableKeys,
    ].join("  "),
  );

  return [
    `SecureFlow Deterministic Rules (${rules.length} total)`,
    "",
    header,
    separator,
    ...body,
    "",
    'Tip: Disable any rule in .secureflow.json via "rules.disabledRules": ["<RULE_ID>"] or a family flag.',
    'Run "secureflow rules list --json" for machine-readable output.',
    "",
  ].join("\n");
}

/**
 * Formats registered deterministic rules as stable JSON output.
 */
export function formatRulesListJson(
  rules: readonly RuleRegistryEntry[] = getRegisteredRules(),
): string {
  return JSON.stringify(buildRulesListJsonPayload(rules), null, 2);
}

/**
 * Returns CLI usage documentation for `secureflow rules`.
 */
export function printRulesHelp(): string {
  return [
    "Usage:",
    "  secureflow rules list [options]",
    "",
    "Subcommands:",
    "  list                    List all registered deterministic rules, CWEs, languages, and disable keys",
    "",
    "Options:",
    "  --json                  Output stable, documented JSON schema",
    "  --severity <level>      Filter by default severity (CRITICAL, HIGH, MEDIUM, LOW, INFO)",
    "  --family <name>         Filter by rule family (e.g. patterns, ssrf, iac, qnx)",
    "  --language <lang>       Filter by language/framework/target (e.g. python, express, go)",
    "  -h, --help              Show this help message",
    "",
  ].join("\n");
}

function readOptionValue(
  args: readonly string[],
  index: number,
  flag: string,
): { ok: true; value: string; nextIndex: number } | { ok: false; error: string } {
  const arg = args[index]!;
  if (arg.startsWith(`${flag}=`)) {
    const val = arg.slice(flag.length + 1);
    if (!val.trim()) {
      return { ok: false, error: `Missing value for ${flag}.` };
    }
    return { ok: true, value: val, nextIndex: index };
  }
  const next = args[index + 1];
  if (!next || next.startsWith("-")) {
    return { ok: false, error: `Missing value for ${flag}.` };
  }
  return { ok: true, value: next, nextIndex: index + 1 };
}

/**
 * Executes the `secureflow rules` CLI command synchronously and returns exit code + output.
 */
export function handleRulesCommand(argv: readonly string[]): RulesCommandResult {
  const args = argv[0] === "rules" ? argv.slice(1) : [...argv];

  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    return {
      exitCode: 0,
      output: printRulesHelp(),
    };
  }

  let json = false;
  const filters: RulesFilterOptions = {};
  const positionals: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--json") {
      json = true;
      continue;
    }
    if (arg === "--severity" || arg.startsWith("--severity=")) {
      const parsed = readOptionValue(args, i, "--severity");
      if (!parsed.ok) {
        return { exitCode: 1, output: `${parsed.error}\n\n${printRulesHelp()}` };
      }
      const upper = parsed.value.trim().toUpperCase() as RuleSeverity;
      if (!VALID_SEVERITIES.has(upper)) {
        return {
          exitCode: 1,
          output: `Invalid severity "${parsed.value}". Expected one of: CRITICAL, HIGH, MEDIUM, LOW, INFO.\n`,
        };
      }
      filters.severity = upper;
      i = parsed.nextIndex;
      continue;
    }
    if (arg === "--family" || arg.startsWith("--family=")) {
      const parsed = readOptionValue(args, i, "--family");
      if (!parsed.ok) {
        return { exitCode: 1, output: `${parsed.error}\n\n${printRulesHelp()}` };
      }
      filters.family = parsed.value;
      i = parsed.nextIndex;
      continue;
    }
    if (arg === "--language" || arg.startsWith("--language=")) {
      const parsed = readOptionValue(args, i, "--language");
      if (!parsed.ok) {
        return { exitCode: 1, output: `${parsed.error}\n\n${printRulesHelp()}` };
      }
      filters.language = parsed.value;
      i = parsed.nextIndex;
      continue;
    }
    if (arg.startsWith("-")) {
      return {
        exitCode: 1,
        output: `Unknown option "${arg}" for "secureflow rules".\n\n${printRulesHelp()}`,
      };
    }
    positionals.push(arg);
  }

  const subcommand = positionals[0];
  if (subcommand === "help") {
    return {
      exitCode: 0,
      output: printRulesHelp(),
    };
  }
  if (subcommand && subcommand !== "list") {
    return {
      exitCode: 1,
      output: `Unknown rules subcommand "${subcommand}". Expected "list".\n\n${printRulesHelp()}`,
    };
  }
  if (positionals.length > 1) {
    return {
      exitCode: 1,
      output: `Unexpected argument "${positionals[1]}" for "secureflow rules list".\n\n${printRulesHelp()}`,
    };
  }

  const matched = filterRegisteredRules(filters);
  return {
    exitCode: 0,
    output: json ? formatRulesListJson(matched) : formatRulesListTable(matched),
  };
}
