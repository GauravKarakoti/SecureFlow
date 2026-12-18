/**
 * Deterministic GraphQL Security Rules (#2838)
 *
 * Detects GraphQL server setup code across Apollo Server, graphql-js
 * (`express-graphql` / `graphql-http`), and GraphQL Yoga in added lines:
 *
 * 1. Introspection enabled without an environment guard (`SEC_GRAPHQL_INTROSPECTION_ENABLED`, CWE-200)
 *    - Flags `introspection: true` or `graphiql: true` when not guarded by
 *      production environment checks (e.g., `process.env.NODE_ENV !== "production"`)
 *      or introspection-disabling rules/plugins (`NoSchemaIntrospectionCustomRule`,
 *      `NoIntrospection`, `useDisableIntrospection`).
 * 2. Missing query depth or complexity/cost limits (`SEC_GRAPHQL_NO_DEPTH_OR_COST_LIMIT`, CWE-400)
 *    - Flags server setup blocks (`new ApolloServer(...)`, `createYoga(...)`,
 *      `createServer(...)` from Yoga, `graphqlHTTP(...)`, `createHandler(...)`)
 *      that do not configure depth/complexity/cost validation rules or plugins
 *      (e.g., `depthLimit`, `graphql-depth-limit`, `createComplexityRule`,
 *      `useDepthLimit`, `useCostLimit`, `@escape.tech/graphql-armor`, etc.).
 *
 * Every finding includes a concise remediation snippet.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import type { Severity } from "@/lib/severity";

export const GRAPHQL_RULE_IDS = {
  INTROSPECTION_ENABLED: "SEC_GRAPHQL_INTROSPECTION_ENABLED",
  NO_DEPTH_OR_COST_LIMIT: "SEC_GRAPHQL_NO_DEPTH_OR_COST_LIMIT",
} as const;

export type GraphqlRuleId = (typeof GRAPHQL_RULE_IDS)[keyof typeof GRAPHQL_RULE_IDS];

export type GraphqlServerLibrary = "apollo" | "graphql-js" | "yoga";

export interface GraphqlRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

interface DetectedServerBlock {
  library: GraphqlServerLibrary;
  libraryLabel: string;
  constructorLine: number;
  endLine: number;
  snippet: string;
  blockText: string;
  hasAddedLine: boolean;
  lines: AnalyzedLine[];
}

const JS_TS_FILE_PATTERN = /\.(?:[cm]?[jt]sx?)$/i;

function isSupportedFile(filename: string): boolean {
  return JS_TS_FILE_PATTERN.test(filename);
}

function isCommentLine(line: string): boolean {
  const trimmed = line.trim();
  return (
    !trimmed || trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")
  );
}

function extractLines(source: string): AnalyzedLine[] {
  if (!source || !source.trim()) return [];
  const isDiff =
    source.includes("@@") &&
    (source.includes("\n+") || source.startsWith("+") || source.includes("--- "));

  if (isDiff) {
    try {
      const parsed = parseUnifiedPatch(source);
      if (parsed.lines.length > 0) {
        return parsed.lines.map((l) => ({
          number: l.number,
          content: l.content,
          kind: l.kind,
        }));
      }
    } catch {
      // Fall through to line-by-line parsing
    }
  }

  return source.split(/\r?\n/).map((content, idx) => ({
    number: idx + 1,
    content,
    kind: "added" as const,
  }));
}

function scrubCommentsAndStringsForBraces(line: string): string {
  return line
    .replace(/\/\/.*$/, "")
    .replace(/'(?:\\.|[^'\\])*'/g, "''")
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/`(?:\\.|[^`\\])*`/g, "``");
}

function hasGraphqlContextInFile(lines: readonly AnalyzedLine[]): boolean {
  const full = lines.map((l) => l.content).join("\n");
  return /(?:@apollo\/server|apollo-server|express-graphql|graphql-http|graphql-yoga|@graphql-yoga\/|buildSchema|GraphQLSchema|typeDefs|resolvers|schema\b)/i.test(
    full,
  );
}

function matchServerStart(
  line: string,
  hasGraphqlImportsOrContext: boolean,
): { library: GraphqlServerLibrary; libraryLabel: string } | null {
  if (/\bnew\s+ApolloServer\s*(?:<[^>]+>)?\s*\(/.test(line)) {
    return { library: "apollo", libraryLabel: "Apollo Server" };
  }
  if (/\bcreateYoga\s*(?:<[^>]+>)?\s*\(/.test(line)) {
    return { library: "yoga", libraryLabel: "GraphQL Yoga" };
  }
  if (/\bnew\s+GraphQLServer\s*(?:<[^>]+>)?\s*\(/.test(line) && hasGraphqlImportsOrContext) {
    return { library: "yoga", libraryLabel: "GraphQL Yoga" };
  }
  if (/\bcreateServer\s*\(/.test(line) && /graphql-yoga|@graphql-yoga/i.test(line)) {
    return { library: "yoga", libraryLabel: "GraphQL Yoga" };
  }
  if (/\bgraphqlHTTP\s*\(/.test(line)) {
    return { library: "graphql-js", libraryLabel: "graphql-js (express-graphql)" };
  }
  if (/\bcreateHandler\s*(?:<[^>]+>)?\s*\(/.test(line) && hasGraphqlImportsOrContext) {
    return { library: "graphql-js", libraryLabel: "graphql-js (graphql-http)" };
  }
  return null;
}

function extractServerBlocks(lines: readonly AnalyzedLine[]): DetectedServerBlock[] {
  const blocks: DetectedServerBlock[] = [];
  const hasContext = hasGraphqlContextInFile(lines);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (isCommentLine(line.content)) continue;

    const startMatch = matchServerStart(line.content, hasContext);
    if (!startMatch) continue;

    // Collect balanced call expression block up to closing `)` or max 60 lines
    let parenDepth = 0;
    let seenOpenParen = false;
    const collected: AnalyzedLine[] = [];
    const maxEnd = Math.min(lines.length, i + 60);

    for (let j = i; j < maxEnd; j++) {
      const cur = lines[j]!;
      collected.push(cur);
      const scrubbed = scrubCommentsAndStringsForBraces(cur.content);
      for (const ch of scrubbed) {
        if (ch === "(") {
          parenDepth++;
          seenOpenParen = true;
        } else if (ch === ")") {
          parenDepth = Math.max(0, parenDepth - 1);
        }
      }
      if (seenOpenParen && parenDepth === 0) {
        break;
      }
    }

    const hasAddedLine = collected.some((l) => l.kind === "added");
    if (!hasAddedLine) continue;

    // Also inspect 5 lines of surrounding context before the constructor for guard helpers
    const blockText = collected.map((l) => l.content).join("\n");
    blocks.push({
      library: startMatch.library,
      libraryLabel: startMatch.libraryLabel,
      constructorLine: line.number,
      endLine: collected[collected.length - 1]!.number,
      snippet: line.content.trim(),
      blockText,
      hasAddedLine,
      lines: collected,
    });
  }

  return blocks;
}

const ENV_GUARD_PATTERNS: readonly RegExp[] = [
  /NODE_ENV\s*!==\s*['"]production['"]/i,
  /NODE_ENV\s*!=\s*['"]production['"]/i,
  /NODE_ENV\s*===?\s*['"](?:development|dev|local|test)['"]/i,
  /!\s*(?:isProd|isProduction|IN_PRODUCTION)\b/i,
  /\b(?:isDev|isDevelopment|enableIntrospection|allowIntrospection|introspectionEnabled)\b/i,
  /process\.env\.[A-Z0-9_]+\s*(?:===?|!==?)\s*['"]/i,
  /import\.meta\.env\.(?:DEV|MODE)\b/i,
];

function hasEnvironmentGuard(exprOrContext: string): boolean {
  return ENV_GUARD_PATTERNS.some((re) => re.test(exprOrContext));
}

function hasIntrospectionDisablePluginOrRule(
  blockText: string,
  surroundingContext: string,
): boolean {
  const combined = `${blockText}\n${surroundingContext}`;
  return (
    /\bNoSchemaIntrospectionCustomRule\b/.test(combined) ||
    /\bNoIntrospection\b/.test(combined) ||
    /\buseDisableIntrospection\b/.test(combined) ||
    /\bdisableIntrospection\b/.test(combined) ||
    /\bblockFieldSuggestions\b/.test(combined) ||
    /\bEnvelopArmor(?:Plugin)?\b/.test(combined)
  );
}

function hasDepthOrCostLimit(blockText: string, fileText: string): boolean {
  const combined = `${blockText}\n${fileText}`;
  const hasLimitKeywordInBlock =
    /\b(?:depthLimit|createDepthLimit|graphql-depth-limit|maxDepth|maxDepthPlugin|queryDepth|depth_limit|depthLimitRule)\b/i.test(
      blockText,
    ) ||
    /\b(?:complexityLimit|createComplexityRule|createComplexityLimitRule|queryComplexity|graphql-query-complexity|costAnalysis|maxCost|maxComplexity|useCostLimit|useDepthLimit|costLimitPlugin|EnvelopArmor|ApolloArmor|costLimitRule|fieldExtensionsEstimator|simpleEstimator|directiveEstimator)\b/i.test(
      blockText,
    );

  if (hasLimitKeywordInBlock) {
    return true;
  }

  // Also check if validationRules or plugins references a variable defined in the same file with depth/cost protection
  const usesValidationOrPluginsVar =
    /\b(?:validationRules|plugins)\s*:\s*(?:\[?\s*([A-Za-z_$][A-Za-z0-9_$]*)|[A-Za-z_$][A-Za-z0-9_$]*)/.exec(
      blockText,
    );
  if (usesValidationOrPluginsVar) {
    const hasFileImportOrDef =
      /\b(?:graphql-depth-limit|graphql-query-complexity|graphql-validation-complexity|@escape\.tech\/graphql-armor|depthLimit|useDepthLimit|useCostLimit|createComplexityRule|EnvelopArmor|ApolloArmor)\b/i.test(
        combined,
      );
    if (hasFileImportOrDef) {
      return true;
    }
  }

  return false;
}

function buildIntrospectionRemediation(library: GraphqlServerLibrary): string {
  if (library === "apollo") {
    return `Disable introspection in production: \`new ApolloServer({ typeDefs, resolvers, introspection: process.env.NODE_ENV !== "production" })\`.`;
  }
  if (library === "yoga") {
    return `Guard GraphiQL/introspection by environment and add \`useDisableIntrospection\`: \`createYoga({ schema, graphiql: process.env.NODE_ENV !== "production", plugins: [useDisableIntrospection({ isDisabled: () => process.env.NODE_ENV === "production" })] })\`.`;
  }
  return `Guard GraphiQL by environment and disable schema introspection in production via validation rules: \`graphqlHTTP({ schema, graphiql: process.env.NODE_ENV !== "production", validationRules: process.env.NODE_ENV === "production" ? [NoSchemaIntrospectionCustomRule] : [] })\`.`;
}

function buildDepthCostRemediation(library: GraphqlServerLibrary): string {
  if (library === "apollo") {
    return `Add query depth and complexity limits in \`validationRules\` (or \`@escape.tech/graphql-armor\`): \`new ApolloServer({ typeDefs, resolvers, validationRules: [depthLimit(7), createComplexityRule({ maximumComplexity: 1000 })] })\`.`;
  }
  if (library === "yoga") {
    return `Enforce query depth and cost limits via plugins (e.g., \`@escape.tech/graphql-armor\`): \`createYoga({ schema, plugins: [maxDepthPlugin({ n: 7 }), costLimitPlugin({ maxCost: 1000 })] })\`.`;
  }
  return `Enforce query depth and complexity limits in \`validationRules\`: \`validationRules: [depthLimit(7), createComplexityLimitRule(1000)]\`.`;
}

interface InternalGraphqlFinding {
  ruleId: GraphqlRuleId;
  cwe: "CWE-200" | "CWE-400";
  severity: Severity;
  title: string;
  lineStart: number;
  lineEnd: number;
  codeSnippet: string;
  description: string;
  remediation: string;
}

function analyzeServerBlock(
  block: DetectedServerBlock,
  allLines: readonly AnalyzedLine[],
): InternalGraphqlFinding[] {
  const findings: InternalGraphqlFinding[] = [];
  const fileText = allLines.map((l) => l.content).join("\n");

  const startIdx = allLines.findIndex((l) => l.number === block.constructorLine);
  const contextBefore =
    startIdx > 0
      ? allLines
          .slice(Math.max(0, startIdx - 5), startIdx)
          .map((l) => l.content)
          .join("\n")
      : "";

  const introspectionDisabledByPlugin = hasIntrospectionDisablePluginOrRule(
    block.blockText,
    contextBefore,
  );

  // Check 1: Introspection or GraphiQL enabled without environment guard
  for (const line of block.lines) {
    if (line.kind !== "added" || isCommentLine(line.content)) continue;
    const trimmed = line.content.trim();

    const introMatch = /\b(introspection|graphiql)\s*:\s*([^,}\n]+)/i.exec(trimmed);
    if (!introMatch) continue;

    const optionName = introMatch[1]!.toLowerCase();
    const expr = introMatch[2]!.trim();

    // Explicitly disabled -> safe
    if (/^false\b/i.test(expr)) {
      continue;
    }

    // Protected by env guard expression on the property or immediate `if` wrapper,
    // or explicitly neutralized by an introspection-disabling plugin/validation rule
    if (
      hasEnvironmentGuard(expr) ||
      hasEnvironmentGuard(contextBefore) ||
      introspectionDisabledByPlugin
    ) {
      continue;
    }

    // Explicit `true` or an unguarded literal triggers finding
    if (/^true\b/i.test(expr)) {
      const remediation = buildIntrospectionRemediation(block.library);
      findings.push({
        ruleId: GRAPHQL_RULE_IDS.INTROSPECTION_ENABLED,
        cwe: "CWE-200",
        severity: "MEDIUM",
        title: `GraphQL Introspection Enabled Without Production Guard (${block.libraryLabel})`,
        lineStart: line.number,
        lineEnd: line.number,
        codeSnippet: trimmed,
        description: `${block.libraryLabel} sets \`${optionName}: true\` without a production environment guard, exposing full GraphQL schema types, queries, and mutations to attackers. Remediation: ${remediation}`,
        remediation,
      });
      break;
    }
  }

  // Check 2: Missing depth / complexity limit on server setup
  if (!hasDepthOrCostLimit(block.blockText, fileText)) {
    const remediation = buildDepthCostRemediation(block.library);
    findings.push({
      ruleId: GRAPHQL_RULE_IDS.NO_DEPTH_OR_COST_LIMIT,
      cwe: "CWE-400",
      severity: "HIGH",
      title: `GraphQL Server Missing Query Depth or Complexity Limits (${block.libraryLabel})`,
      lineStart: block.constructorLine,
      lineEnd: block.endLine,
      codeSnippet: block.snippet,
      description: `${block.libraryLabel} setup does not configure query depth or complexity/cost validation limits, leaving the API vulnerable to deeply nested or expensive denial-of-service queries. Remediation: ${remediation}`,
      remediation,
    });
  }

  return findings;
}

/**
 * Evaluates all changed files deterministically for GraphQL security misconfigurations (#2838).
 */
export function runGraphqlSecurityRules(
  fileChanges: readonly FileChange[],
  options: GraphqlRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) {
    return [];
  }

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("graphql") ||
    disabledSet.has("graphqlRules") ||
    disabledSet.has("graphql-rules")
  ) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    if (!isSupportedFile(file.filename)) continue;

    const source = file.patch && file.patch.trim() ? file.patch : file.content;
    if (!source || !source.trim()) continue;

    const lines = extractLines(source);
    if (lines.length === 0) continue;

    const blocks = extractServerBlocks(lines);
    if (blocks.length === 0) continue;

    const langInfo = detectFileLanguage(file.filename, source);

    for (const block of blocks) {
      const blockFindings = analyzeServerBlock(block, lines);
      for (const item of blockFindings) {
        if (disabledSet.has(item.ruleId)) continue;

        const dedupKey = `${file.filename}:${item.lineStart}:${item.ruleId}`;
        if (seenKeys.has(dedupKey)) continue;
        seenKeys.add(dedupKey);

        const baseFingerprint = computeFingerprint(
          repositoryId,
          file.filename,
          item.title,
          item.codeSnippet,
        );
        const dynFp = computeDynamicFingerprint(
          repositoryId,
          file.filename,
          item.title,
          item.codeSnippet,
        );

        findings.push({
          type: item.title,
          severity: item.severity,
          cwe: item.cwe,
          description: `[${item.ruleId}] ${item.description}`,
          remediation: item.remediation,
          fileLocation: file.filename,
          lineStart: item.lineStart,
          lineEnd: item.lineEnd,
          codeSnippet: item.codeSnippet,
          fingerprint: baseFingerprint,
          dynamicFingerprint: dynFp.fingerprint,
          matchedSignatures: [item.ruleId, `graphql-${block.library}`],
          confidence: "HIGH",
          confidenceReason: `Deterministic GraphQL security rule (${item.ruleId}) for ${block.libraryLabel}`,
          language: langInfo.language,
        });
      }
    }
  }

  return findings;
}
