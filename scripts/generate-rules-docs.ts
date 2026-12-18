import fs from "node:fs";
import path from "node:path";
import prettier from "prettier";
import {
  DETERMINISTIC_RULE_CATALOG,
  type DeterministicRuleCatalogEntry,
  type RuleCatalogCategory,
  type RuleFixtureExample,
} from "../src/lib/rules/catalog";

export const DEFAULT_RULES_DOCS_RELATIVE_PATH = "docs/rules.md";

const CATEGORY_ORDER: readonly RuleCatalogCategory[] = [
  "Injection & Web Sinks",
  "Authentication, CORS & Cookies",
  "Cryptography & Secrets",
  "Error Handling & Debug Exposure",
  "Dangerous Language Patterns",
  "Supply Chain & Dependencies",
  "Obfuscation, Outbound & Unicode",
  "Infrastructure-as-Code (IaC)",
  "GitHub Actions Workflows",
];

function slugifyHeading(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, "")
    .trim()
    .replace(/\s+/g, "-");
}

function escapeTableCell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
}

/**
 * Escapes raw angle brackets and VitePress/Vue mustache expressions (`${{ ... }}`)
 * in Markdown prose so VitePress compilation never parses them as Vue directives
 * or template interpolations.
 */
function escapeProseForVitePress(text: string): string {
  return text
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(
      /\$\{\{([^}]+)\}\}/g,
      (_match, inner) => `<code v-pre>$&#123;&#123;${inner}&#125;&#125;</code>`,
    );
}

function readFixtureSnippet(example: RuleFixtureExample, repoRoot: string, maxLines = 24): string {
  const fullPath = path.resolve(repoRoot, example.fixturePath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Missing fixture file referenced by rule catalog: ${example.fixturePath}`);
  }

  const raw = example.inlineCode ?? fs.readFileSync(fullPath, "utf8");
  const normalized = raw.replace(/\r\n/g, "\n").trimEnd();
  const lines = normalized.split("\n");
  if (lines.length <= maxLines) {
    return normalized;
  }
  return [...lines.slice(0, maxLines), `... (truncated; see ${example.fixturePath})`].join("\n");
}

function renderCodeFence(code: string, language: string): string {
  const fence = code.includes("```") ? "````" : "```";
  return `${fence}${language}\n${code}\n${fence}`;
}

/**
 * Renders the complete `docs/rules.md` Markdown reference deterministically from
 * `DETERMINISTIC_RULE_CATALOG` and on-disk fixture files.
 */
export async function renderRulesMarkdown(repoRoot: string = process.cwd()): Promise<string> {
  const rulesByCategory = new Map<RuleCatalogCategory, DeterministicRuleCatalogEntry[]>();
  for (const cat of CATEGORY_ORDER) {
    rulesByCategory.set(cat, []);
  }
  for (const rule of DETERMINISTIC_RULE_CATALOG) {
    const list = rulesByCategory.get(rule.category);
    if (!list) {
      throw new Error(`Unknown rule catalog category: ${rule.category}`);
    }
    list.push(rule);
  }

  const lines: string[] = [
    "<!-- GENERATED FILE — DO NOT EDIT MANUALLY. Run: npm run docs:rules -->",
    "",
    "# Deterministic Security Rules Reference",
    "",
    `SecureFlow runs **${DETERMINISTIC_RULE_CATALOG.length}** deterministic security rules offline across application code, dependency manifests, Infrastructure-as-Code templates, and GitHub Actions workflows before or alongside LLM analysis.`,
    "",
    "Every rule below can be silenced individually in `.secureflow.json` via `disabledRules` or disabled at the family level using its documented configuration flag.",
    "",
    "## Disabling Rules in `.secureflow.json`",
    "",
    "```json",
    "{",
    '  "disabledRules": ["SEC_SSRF", "SEC_COOKIE_MISSING_SAMESITE"],',
    '  "weakCryptoRulesEnabled": false',
    "}",
    "```",
    "",
    "## Categories",
    "",
  ];

  for (const category of CATEGORY_ORDER) {
    const group = rulesByCategory.get(category) ?? [];
    if (group.length === 0) continue;
    lines.push(`- [${category}](#${slugifyHeading(category)}) (${group.length} rules)`);
  }

  lines.push("", "## Summary Table", "");
  lines.push("| Rule ID | CWE | Severity | Languages | Disable Key |");
  lines.push("| --- | --- | --- | --- | --- |");

  for (const rule of DETERMINISTIC_RULE_CATALOG) {
    const anchor = `#${slugifyHeading(rule.id)}`;
    const disableCell = rule.familyFlag
      ? `\`${rule.disableKey}\` (or \`${rule.familyFlag}\`)`
      : `\`${rule.disableKey}\``;
    lines.push(
      `| [\`${rule.id}\`](${anchor}) | ${escapeTableCell(rule.cwe)} | ${rule.severity} | ${escapeTableCell(rule.languages.join(", "))} | ${escapeTableCell(disableCell)} |`,
    );
  }

  for (const category of CATEGORY_ORDER) {
    const group = rulesByCategory.get(category) ?? [];
    if (group.length === 0) continue;

    lines.push("", `## ${category}`, "");

    for (const rule of group) {
      const disableConfig = rule.familyFlag
        ? `\`${rule.disableKey}\` (family flag: \`${rule.familyFlag}\`)`
        : `\`${rule.disableKey}\``;

      lines.push(`### ${rule.id}`, "");
      lines.push(`**${escapeProseForVitePress(rule.name)}**`, "");
      lines.push(escapeProseForVitePress(rule.description), "");
      lines.push(`- **CWE:** \`${rule.cwe}\``);
      lines.push(`- **Severity:** \`${rule.severity}\``);
      lines.push(`- **Languages:** ${rule.languages.join(", ")}`);
      lines.push(`- **Disable:** ${disableConfig}`);
      lines.push("");

      const vulnerableCode = readFixtureSnippet(rule.vulnerableExample, repoRoot);
      const safeCode = readFixtureSnippet(rule.safeExample, repoRoot);

      lines.push(
        `**Vulnerable example** ([\`${rule.vulnerableExample.fixturePath}\`](../${rule.vulnerableExample.fixturePath})):`,
        "",
        renderCodeFence(vulnerableCode, rule.vulnerableExample.language),
        "",
        `**Safe example** ([\`${rule.safeExample.fixturePath}\`](../${rule.safeExample.fixturePath})):`,
        "",
        renderCodeFence(safeCode, rule.safeExample.language),
        "",
      );
    }
  }

  const rawMarkdown = `${lines.join("\n").trimEnd()}\n`;
  const prettierConfigPath = path.resolve(repoRoot, ".prettierrc.json");
  const prettierConfig = fs.existsSync(prettierConfigPath)
    ? (JSON.parse(fs.readFileSync(prettierConfigPath, "utf8")) as prettier.Options)
    : {};
  return prettier.format(rawMarkdown, {
    ...prettierConfig,
    parser: "markdown",
  });
}

export interface SyncRulesDocsResult {
  inSync: boolean;
  outputPath: string;
  written: boolean;
}

export async function syncRulesDocs(
  options: { repoRoot?: string; outputRelPath?: string; checkOnly?: boolean } = {},
): Promise<SyncRulesDocsResult> {
  const repoRoot = path.resolve(options.repoRoot ?? process.cwd());
  const outputPath = path.resolve(
    repoRoot,
    options.outputRelPath ?? DEFAULT_RULES_DOCS_RELATIVE_PATH,
  );
  const rendered = await renderRulesMarkdown(repoRoot);

  const existing = fs.existsSync(outputPath)
    ? fs.readFileSync(outputPath, "utf8").replace(/\r\n/g, "\n")
    : null;

  const inSync = existing === rendered;

  if (options.checkOnly) {
    return { inSync, outputPath, written: false };
  }

  if (!inSync) {
    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    fs.writeFileSync(outputPath, rendered, "utf8");
    return { inSync: false, outputPath, written: true };
  }

  return { inSync: true, outputPath, written: false };
}

async function main(): Promise<void> {
  const args = new Set(process.argv.slice(2));
  const checkOnly = args.has("--check");
  const result = await syncRulesDocs({ checkOnly });

  if (checkOnly) {
    if (!result.inSync) {
      console.error(
        `❌ ${path.relative(process.cwd(), result.outputPath)} is out of date with the deterministic rule catalog.`,
      );
      console.error("Run `npm run docs:rules` and commit the updated docs/rules.md.");
      process.exit(1);
    }
    console.log(
      `✅ ${path.relative(process.cwd(), result.outputPath)} is up to date (${DETERMINISTIC_RULE_CATALOG.length} deterministic rules).`,
    );
    return;
  }

  console.log(
    `Generated ${path.relative(process.cwd(), result.outputPath)} (${DETERMINISTIC_RULE_CATALOG.length} deterministic rules).`,
  );
}

const isMain = process.argv[1] && /generate-rules-docs(\.ts|\.js)?$/.test(process.argv[1]);
if (isMain) {
  void main();
}
