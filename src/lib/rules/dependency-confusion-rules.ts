/**
 * Deterministic Dependency Confusion & Misconfigured Registry Rules (#3198)
 *
 * Detects package-registry misconfigurations that allow public packages to
 * shadow or override internal packages (CWE-427):
 *
 * 1. `SEC_DEP_PIP_EXTRA_INDEX_URL`:
 *    Secondary pip index configuration (`--extra-index-url`, `extra-index-url =`,
 *    `PIP_EXTRA_INDEX_URL`) in `pip.conf`, `pip.ini`, `requirements*.txt`,
 *    `constraints*.txt`, `pyproject.toml`, `setup.cfg`, and `Dockerfile`s.
 *    Single trusted `--index-url` / `index-url =` / `PIP_INDEX_URL` settings are not flagged.
 *
 * 2. `SEC_DEP_NPM_SCOPED_NO_REGISTRY_MAPPING`:
 *    Scoped npm packages (`@scope/package`) referenced in `.npmrc`, `package.json`,
 *    or `Dockerfile` install commands without an explicit `@scope:registry=` mapping
 *    (falling back to public npm if the scope is unclaimed).
 *
 * 3. `SEC_DEP_UNSCOPED_PRIVATE_REGISTRY`:
 *    Unscoped internal-looking package names used alongside private registry
 *    configurations in `.npmrc`, `package.json`, or `Dockerfile`s, where a public
 *    package of the same name can hijack resolution unless scoped or locked to
 *    a single trusted virtual index with hash/lockfile integrity verification.
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const DEPENDENCY_CONFUSION_RULE_IDS = {
  PIP_EXTRA_INDEX_URL: "SEC_DEP_PIP_EXTRA_INDEX_URL",
  NPM_SCOPED_NO_REGISTRY_MAPPING: "SEC_DEP_NPM_SCOPED_NO_REGISTRY_MAPPING",
  UNSCOPED_PRIVATE_REGISTRY: "SEC_DEP_UNSCOPED_PRIVATE_REGISTRY",
} as const;

export type DependencyConfusionRuleId =
  (typeof DEPENDENCY_CONFUSION_RULE_IDS)[keyof typeof DEPENDENCY_CONFUSION_RULE_IDS];

export interface DependencyConfusionRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
}

interface ExtractedLine {
  number: number;
  content: string;
}

interface ExtractedFileLines {
  file: FileChange;
  kind:
    "npmrc" | "pip_conf" | "requirements" | "dockerfile" | "package_json" | "pyproject" | "other";
  /** Added lines when a unified diff is present, or all file lines when scanning raw content. */
  targetLines: ExtractedLine[];
  /** Added + context lines visible in the change (excluding deleted `-` lines). */
  visibleLines: ExtractedLine[];
}

const PUBLIC_NPM_HOSTS = new Set([
  "registry.npmjs.org",
  "registry.npmjs.com",
  "registry.yarnpkg.com",
  "registry.npmmirror.com",
  "r.cnpmjs.org",
]);

const WELL_KNOWN_PUBLIC_NPM_SCOPES = new Set([
  "types",
  "babel",
  "eslint",
  "eslint-community",
  "typescript-eslint",
  "testing-library",
  "radix-ui",
  "tanstack",
  "hookform",
  "octokit",
  "opentelemetry",
  "vitejs",
  "next",
  "vercel",
  "playwright",
  "vitest",
  "prisma",
  "storybook",
  "heroicons",
  "headlessui",
  "tailwindcss",
  "sveltejs",
  "angular",
  "vue",
  "nestjs",
  "trpc",
  "aws-sdk",
  "azure",
  "google-cloud",
  "grpc",
  "modelcontextprotocol",
  "sentry",
  "stripe",
  "supabase",
  "clerk",
  "upstash",
  "changesets",
  "commitlint",
  "remix-run",
  "floating-ui",
  "dnd-kit",
  "emotion",
  "mui",
  "chakra-ui",
  "apollo",
  "graphql",
  "zod",
  "react-hook-form",
  "sinonjs",
  "hono",
  "t3-oss",
]);

const INTERNAL_NAME_RE =
  /(?:^|[-_.])(?:internal|private|corp|company|inhouse|intranet|enterprise)(?:[-_.]|$)/i;
const INTERNAL_SCOPE_RE =
  /^(?:internal|private|corp|company|enterprise|inhouse|intranet|local-dev)(?:[-_a-z0-9]*)?$/i;

const PIP_EXTRA_INDEX_FLAG_RE = /(?:^|\s)--extra-index-url(?:\s*=|\s+)([^\s\\'"]+)/i;
const PIP_CONF_EXTRA_INDEX_RE = /^\s*extra[-_]index[-_]url\s*=\s*(.+)$/i;
const PIP_ENV_EXTRA_INDEX_RE = /\bPIP_EXTRA_INDEX_URL\s*=\s*["']?([^\s"'`\\]+)/i;

const NPMRC_SCOPED_MAPPING_RE = /^\s*@([a-z0-9][a-z0-9._-]*):registry\s*=\s*([^\s#;]+)/i;
const NPMRC_REGISTRY_RE = /^\s*registry\s*=\s*([^\s#;]+)/i;
const NPMRC_SCOPE_SETTING_RE = /^\s*scope\s*=\s*@?([a-z0-9][a-z0-9._-]*)/i;
const NPMRC_AUTH_HOST_RE =
  /^\s*\/\/([^/:\s]+)(?::\d+)?(?:\/[^\s:]*)?:_(?:authToken|auth|password|username)\s*=/i;

const DOCKER_NPM_REGISTRY_FLAG_RE = /--registry(?:=|\s+)["']?([^\s"'`\\]+)/i;
const DOCKER_NPM_SCOPED_REGISTRY_FLAG_RE =
  /--@([a-z0-9][a-z0-9._-]*):registry(?:=|\s+)([^\s"'`\\]+)/gi;
const DOCKER_ENV_NPM_REGISTRY_RE = /\bNPM_CONFIG_REGISTRY\s*=\s*["']?([^\s"'`\\]+)/i;
const DOCKER_NPM_INSTALL_RE =
  /\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add|ci|dlx|exec)\b([^\n&;|\\]*)/gi;

const PACKAGE_JSON_DEP_SECTION_RE =
  /^"(dependencies|devDependencies|optionalDependencies|peerDependencies)"\s*:\s*\{/;
const PACKAGE_JSON_ENTRY_RE = /^\s*"(@?[a-z0-9][a-z0-9._-]*(?:\/[a-z0-9._-]+)?)"\s*:\s*"([^"]+)"/i;

const URL_HOST_RE = /^https?:\/\/([^/:?#\s]+)/i;

function classifyFile(filename: string): ExtractedFileLines["kind"] {
  const norm = filename.replace(/\\/g, "/").toLowerCase();
  const base = path.posix.basename(norm);

  if (base === ".npmrc" || base === "npmrc" || base.endsWith(".npmrc")) {
    return "npmrc";
  }
  if (base === "pip.conf" || base === "pip.ini" || /(?:^|\/)\.pip\/pip\.conf$/.test(norm)) {
    return "pip_conf";
  }
  if (
    /^(?:dev[-_]?|test[-_]?)?(?:requirements|constraints)(?:[-_.][a-z0-9._-]+)?\.txt$/.test(base)
  ) {
    return "requirements";
  }
  if (
    base === "dockerfile" ||
    base === "containerfile" ||
    base.startsWith("dockerfile.") ||
    base.endsWith(".dockerfile")
  ) {
    return "dockerfile";
  }
  if (base === "package.json") {
    return "package_json";
  }
  if (base === "pyproject.toml" || base === "setup.cfg") {
    return "pyproject";
  }
  return "other";
}

function extractLinesFromFile(file: FileChange): {
  targetLines: ExtractedLine[];
  visibleLines: ExtractedLine[];
} {
  const patch = file.patch ?? "";
  if (patch.trim()) {
    if (patch.includes("@@")) {
      const parsed = parseUnifiedPatch(patch);
      const targetLines: ExtractedLine[] = [];
      const visibleLines: ExtractedLine[] = [];
      for (const line of parsed.lines) {
        visibleLines.push({ number: line.number, content: line.content });
        if (line.kind === "added") {
          targetLines.push({ number: line.number, content: line.content });
        }
      }
      return { targetLines, visibleLines };
    }

    const rawPatchLines = patch.replace(/\r\n/g, "\n").split("\n");
    const targetLines: ExtractedLine[] = [];
    const visibleLines: ExtractedLine[] = [];
    let lineNum = 1;
    for (const line of rawPatchLines) {
      if (line.startsWith("+++") || line.startsWith("---")) continue;
      if (line.startsWith("+")) {
        const text = line.slice(1);
        targetLines.push({ number: lineNum, content: text });
        visibleLines.push({ number: lineNum, content: text });
        lineNum++;
      } else if (!line.startsWith("-")) {
        const text = line.startsWith(" ") ? line.slice(1) : line;
        visibleLines.push({ number: lineNum, content: text });
        lineNum++;
      }
    }
    return { targetLines, visibleLines };
  }

  const content = file.content ?? "";
  if (!content.trim()) {
    return { targetLines: [], visibleLines: [] };
  }

  const all = content
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line, idx) => ({ number: idx + 1, content: line }));

  return { targetLines: all, visibleLines: all };
}

function extractHost(urlOrValue: string): string | null {
  const match = URL_HOST_RE.exec(urlOrValue.trim());
  return match?.[1]?.toLowerCase() ?? null;
}

function isPrivateNpmRegistryUrl(rawUrl: string): boolean {
  const host = extractHost(rawUrl);
  if (!host) return false;
  return !PUBLIC_NPM_HOSTS.has(host);
}

function extractOrgTokensFromHost(host: string): string[] {
  const labels = host
    .toLowerCase()
    .split(".")
    .filter(
      (part) =>
        part.length >= 3 &&
        ![
          "npm",
          "pypi",
          "pkg",
          "pkgs",
          "registry",
          "artifactory",
          "nexus",
          "packages",
          "internal",
          "private",
          "local",
          "corp",
          "com",
          "org",
          "net",
          "io",
          "dev",
          "app",
          "cloud",
          "artifacts",
          "simple",
          "api",
        ].includes(part),
    );
  return labels;
}

function isLikelyInternalUnscopedPackage(
  pkgName: string,
  privateHostTokens: readonly string[],
): boolean {
  if (!pkgName || pkgName.startsWith("@")) return false;
  if (INTERNAL_NAME_RE.test(pkgName)) return true;
  const lower = pkgName.toLowerCase();
  for (const token of privateHostTokens) {
    if (lower === token || lower.startsWith(`${token}-`) || lower.startsWith(`${token}_`)) {
      return true;
    }
  }
  return false;
}

function isCommentLine(line: string, kind: ExtractedFileLines["kind"]): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (kind === "npmrc" || kind === "pip_conf") {
    return trimmed.startsWith("#") || trimmed.startsWith(";");
  }
  return trimmed.startsWith("#");
}

function extractLineSnippet(line: string): string {
  const trimmed = line.trim();
  return trimmed.length > 220 ? `${trimmed.slice(0, 217)}...` : trimmed;
}

function buildRemediationText(ruleId: DependencyConfusionRuleId, context: string): string {
  const sharedGuidance = [
    "1. Use `--index-url` (or `index-url = ...` in `pip.conf`) pointing to a single trusted private/virtual proxy index instead of `--extra-index-url` so pip never falls back across multiple indexes.",
    "2. Configure explicit npm scope mappings in `.npmrc` (`@your-scope:registry=https://registry.example.internal/`) and claim internal scope names so scoped packages never resolve from the public registry.",
    "3. Enforce lockfile integrity checks (`npm ci` with `package-lock.json` integrity hashes or `pip install --require-hashes`) to block unexpected upstream substitutions.",
  ];

  if (ruleId === DEPENDENCY_CONFUSION_RULE_IDS.PIP_EXTRA_INDEX_URL) {
    return [`Secondary pip index configuration detected (${context}).`, ...sharedGuidance].join(
      "\n",
    );
  }

  if (ruleId === DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING) {
    return [
      `Scoped npm package referenced without an explicit registry mapping (${context}).`,
      ...sharedGuidance,
    ].join("\n");
  }

  return [
    `Unscoped internal package name used alongside a private registry (${context}).`,
    "Rename internal packages under a reserved organization `@scope`, add an explicit `@scope:registry=` mapping, or route all installs through a single virtual registry:",
    ...sharedGuidance,
  ].join("\n");
}

function collectRegistryContext(extractedFiles: readonly ExtractedFileLines[]) {
  const mappedScopes = new Set<string>();
  const privateNpmHosts: string[] = [];
  const privateHostTokens = new Set<string>();
  let hasNpmrcFile = false;
  let hasNpmrcPrivateRegistry = false;

  for (const ef of extractedFiles) {
    if (ef.kind === "npmrc") {
      hasNpmrcFile = true;
      for (const line of ef.visibleLines) {
        if (isCommentLine(line.content, "npmrc")) continue;

        const scopedMatch = NPMRC_SCOPED_MAPPING_RE.exec(line.content);
        if (scopedMatch?.[1]) {
          mappedScopes.add(scopedMatch[1].toLowerCase());
        }

        const regMatch = NPMRC_REGISTRY_RE.exec(line.content);
        if (regMatch?.[1] && isPrivateNpmRegistryUrl(regMatch[1])) {
          hasNpmrcPrivateRegistry = true;
          const host = extractHost(regMatch[1]);
          if (host) {
            privateNpmHosts.push(host);
            for (const tok of extractOrgTokensFromHost(host)) {
              privateHostTokens.add(tok);
            }
          }
        }

        const authHostMatch = NPMRC_AUTH_HOST_RE.exec(line.content);
        if (authHostMatch?.[1] && !PUBLIC_NPM_HOSTS.has(authHostMatch[1].toLowerCase())) {
          hasNpmrcPrivateRegistry = true;
          const host = authHostMatch[1].toLowerCase();
          privateNpmHosts.push(host);
          for (const tok of extractOrgTokensFromHost(host)) {
            privateHostTokens.add(tok);
          }
        }
      }
    } else if (ef.kind === "dockerfile") {
      for (const line of ef.visibleLines) {
        if (isCommentLine(line.content, "dockerfile")) continue;

        DOCKER_NPM_SCOPED_REGISTRY_FLAG_RE.lastIndex = 0;
        let scopedFlagMatch: RegExpExecArray | null;
        while ((scopedFlagMatch = DOCKER_NPM_SCOPED_REGISTRY_FLAG_RE.exec(line.content)) !== null) {
          if (scopedFlagMatch[1]) {
            mappedScopes.add(scopedFlagMatch[1].toLowerCase());
          }
        }

        const envRegMatch = DOCKER_ENV_NPM_REGISTRY_RE.exec(line.content);
        if (envRegMatch?.[1] && isPrivateNpmRegistryUrl(envRegMatch[1])) {
          const host = extractHost(envRegMatch[1]);
          if (host) {
            privateNpmHosts.push(host);
            for (const tok of extractOrgTokensFromHost(host)) {
              privateHostTokens.add(tok);
            }
          }
        }

        const cliRegMatch = DOCKER_NPM_REGISTRY_FLAG_RE.exec(line.content);
        if (cliRegMatch?.[1] && isPrivateNpmRegistryUrl(cliRegMatch[1])) {
          const host = extractHost(cliRegMatch[1]);
          if (host) {
            privateNpmHosts.push(host);
            for (const tok of extractOrgTokensFromHost(host)) {
              privateHostTokens.add(tok);
            }
          }
        }
      }
    }
  }

  return {
    mappedScopes,
    privateNpmHosts,
    privateHostTokens: Array.from(privateHostTokens),
    hasNpmrcFile,
    hasNpmrcPrivateRegistry,
  };
}

function makeFinding(params: {
  ruleId: DependencyConfusionRuleId;
  severity: Severity;
  fileLocation: string;
  lineNumber: number;
  codeSnippet: string;
  summary: string;
  remediationContext: string;
  sigToken: string;
  repositoryId: string;
}): ScanFinding {
  const remediation = buildRemediationText(params.ruleId, params.remediationContext);
  const sigInput = `${params.ruleId}:${params.fileLocation}:${params.sigToken}`;

  return {
    type: "Misconfig",
    category: "supply-chain",
    severity: params.severity,
    confidence: "HIGH",
    confidenceReason: `Deterministic dependency confusion rule (${params.ruleId})`,
    fileLocation: params.fileLocation,
    lineStart: params.lineNumber,
    lineEnd: params.lineNumber,
    codeSnippet: params.codeSnippet,
    description: `[${params.ruleId}] (CWE-427) ${params.summary}\n\n${remediation}`,
    remediation,
    guidance: remediation,
    cwe: "CWE-427",
    matchedSignatures: [params.ruleId],
    complianceTags: ["SUPPLY_CHAIN", "CWE-427"],
    fingerprint: computeFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Misconfig",
      sigInput,
    ),
    dynamicFingerprint: computeDynamicFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Misconfig",
      sigInput,
    ).fingerprint,
  };
}

/**
 * Inspects `.npmrc`, `pip.conf`, `requirements*.txt`, `pyproject.toml`, `package.json`,
 * and `Dockerfile` changes for dependency confusion / CWE-427 misconfigurations (#3198).
 */
export function runDependencyConfusionRules(
  fileChanges: readonly FileChange[],
  options: DependencyConfusionRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "dependencyConfusion",
  );

  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const extractedFiles: ExtractedFileLines[] = [];

  for (const file of fileChanges) {
    const kind = classifyFile(file.filename);
    if (kind === "other") continue;
    const { targetLines, visibleLines } = extractLinesFromFile(file);
    if (targetLines.length === 0) continue;
    extractedFiles.push({ file, kind, targetLines, visibleLines });
  }

  if (extractedFiles.length === 0) {
    return [];
  }

  const ctx = collectRegistryContext(extractedFiles);
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  const pushUniqueFinding = (finding: ScanFinding, dedupKey: string) => {
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);
    findings.push(finding);
  };

  for (const ef of extractedFiles) {
    const { file, kind, targetLines } = ef;

    // 1. Secondary pip index settings (--extra-index-url / extra-index-url / PIP_EXTRA_INDEX_URL)
    if (
      !filter.isRuleDisabled(DEPENDENCY_CONFUSION_RULE_IDS.PIP_EXTRA_INDEX_URL) &&
      (kind === "pip_conf" ||
        kind === "requirements" ||
        kind === "dockerfile" ||
        kind === "pyproject")
    ) {
      for (const line of targetLines) {
        if (isCommentLine(line.content, kind)) continue;

        let matchedSource: string | null = null;
        const flagMatch = PIP_EXTRA_INDEX_FLAG_RE.exec(line.content);
        if (flagMatch) {
          matchedSource = "--extra-index-url";
        } else if (
          (kind === "pip_conf" || kind === "pyproject") &&
          PIP_CONF_EXTRA_INDEX_RE.test(line.content)
        ) {
          matchedSource = "extra-index-url";
        } else if (kind === "dockerfile" && PIP_ENV_EXTRA_INDEX_RE.test(line.content)) {
          matchedSource = "PIP_EXTRA_INDEX_URL";
        }

        if (matchedSource) {
          pushUniqueFinding(
            makeFinding({
              ruleId: DEPENDENCY_CONFUSION_RULE_IDS.PIP_EXTRA_INDEX_URL,
              severity: "HIGH",
              fileLocation: file.filename,
              lineNumber: line.number,
              codeSnippet: extractLineSnippet(line.content),
              summary: `Pip secondary package index setting (\`${matchedSource}\`) configured in \`${file.filename}\`. Using multiple indexes allows an attacker to publish a higher-versioned public package on PyPI to hijack internal package installs.`,
              remediationContext: `setting \`${matchedSource}\` in \`${file.filename}\``,
              sigToken: `${line.number}:${matchedSource}`,
              repositoryId,
            }),
            `${DEPENDENCY_CONFUSION_RULE_IDS.PIP_EXTRA_INDEX_URL}:${file.filename}:${line.number}`,
          );
        }
      }
    }

    // 2 & 3. .npmrc checks: unmapped `scope=` setting & bare private registry paired with unscoped internal usage
    if (kind === "npmrc") {
      for (const line of targetLines) {
        if (isCommentLine(line.content, "npmrc")) continue;

        if (!filter.isRuleDisabled(DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING)) {
          const scopeMatch = NPMRC_SCOPE_SETTING_RE.exec(line.content);
          if (scopeMatch?.[1]) {
            const scopeName = scopeMatch[1].toLowerCase();
            if (!ctx.mappedScopes.has(scopeName)) {
              pushUniqueFinding(
                makeFinding({
                  ruleId: DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING,
                  severity: "HIGH",
                  fileLocation: file.filename,
                  lineNumber: line.number,
                  codeSnippet: extractLineSnippet(line.content),
                  summary: `npm scope \`@${scopeName}\` is referenced in \`${file.filename}\` without an explicit \`@${scopeName}:registry=\` mapping.`,
                  remediationContext: `scope \`@${scopeName}\` missing \`@${scopeName}:registry=\``,
                  sigToken: `scope:${scopeName}`,
                  repositoryId,
                }),
                `${DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING}:${file.filename}:scope:${scopeName}`,
              );
            }
          }
        }
      }
    }

    // package.json checks: scoped dependencies missing @scope:registry= AND unscoped internal packages alongside private registries
    if (kind === "package_json") {
      let packageSelfScope: string | null = null;
      for (const vl of ef.visibleLines) {
        const nameMatch = /^\s*"name"\s*:\s*"@([a-z0-9][a-z0-9._-]*)\/[^"]+"/i.exec(vl.content);
        if (nameMatch?.[1]) {
          packageSelfScope = nameMatch[1].toLowerCase();
          break;
        }
      }

      // Build line->section lookup across visibleLines so we only inspect dependency blocks when structured,
      // falling back cleanly if patch shows only added dependency lines inside a hunk.
      const lineSectionMap = new Map<number, string>();
      let currentSection = "";
      let braceDepthAfterSection = 0;
      for (const vl of ef.visibleLines) {
        const trimmed = vl.content.trim();
        const sectionMatch = PACKAGE_JSON_DEP_SECTION_RE.exec(trimmed);
        if (sectionMatch?.[1]) {
          currentSection = sectionMatch[1];
          braceDepthAfterSection = 1;
          lineSectionMap.set(vl.number, currentSection);
          continue;
        }
        if (currentSection) {
          lineSectionMap.set(vl.number, currentSection);
          for (const ch of trimmed) {
            if (ch === "{") braceDepthAfterSection++;
            else if (ch === "}") braceDepthAfterSection--;
          }
          if (braceDepthAfterSection <= 0) {
            currentSection = "";
          }
        }
      }

      for (const line of targetLines) {
        const trimmed = line.content.trim();
        if (trimmed.startsWith('"name"') || trimmed.startsWith('"version"')) continue;

        const depMatch = PACKAGE_JSON_ENTRY_RE.exec(line.content);
        if (!depMatch) continue;
        const pkgName = depMatch[1];
        const pkgSpec = depMatch[2];
        // Ignore workspace / file / url protocols or non-dependency metadata keys
        const section = lineSectionMap.get(line.number);
        const looksLikeVersionRange =
          /^(?:\^|~|>=?|<=?|=)?\d+\.\d+|^\*$|^workspace:|^npm:/i.test(pkgSpec) ||
          section !== undefined;
        if (!looksLikeVersionRange) continue;
        if (/^(?:file:|git\+|https?:|link:|portal:|patch:)/i.test(pkgSpec)) continue;

        if (pkgName.startsWith("@")) {
          if (filter.isRuleDisabled(DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING)) {
            continue;
          }
          const slashIdx = pkgName.indexOf("/");
          if (slashIdx <= 1) continue;
          const scope = pkgName.slice(1, slashIdx).toLowerCase();

          if (ctx.mappedScopes.has(scope)) continue;

          const isPublicWellKnown = WELL_KNOWN_PUBLIC_NPM_SCOPES.has(scope);
          const isExplicitlyInternal =
            INTERNAL_SCOPE_RE.test(scope) ||
            (packageSelfScope !== null && scope === packageSelfScope);
          const shouldFlag =
            (!isPublicWellKnown && ctx.hasNpmrcFile) ||
            (!isPublicWellKnown && isExplicitlyInternal);

          if (shouldFlag) {
            pushUniqueFinding(
              makeFinding({
                ruleId: DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING,
                severity: "HIGH",
                fileLocation: file.filename,
                lineNumber: line.number,
                codeSnippet: extractLineSnippet(line.content),
                summary: `Scoped package \`${pkgName}\` in \`${file.filename}\` has no \`@${scope}:registry=\` mapping${ctx.hasNpmrcFile ? " in `.npmrc`" : ""}. If \`@${scope}\` falls back to the public npm registry, a malicious package could take precedence.`,
                remediationContext: `\`${pkgName}\` missing \`@${scope}:registry=\` mapping`,
                sigToken: `${line.number}:${pkgName}`,
                repositoryId,
              }),
              `${DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING}:${file.filename}:${pkgName}`,
            );
          }
        } else if (
          !filter.isRuleDisabled(DEPENDENCY_CONFUSION_RULE_IDS.UNSCOPED_PRIVATE_REGISTRY) &&
          (ctx.hasNpmrcPrivateRegistry || ctx.privateNpmHosts.length > 0) &&
          isLikelyInternalUnscopedPackage(pkgName, ctx.privateHostTokens)
        ) {
          pushUniqueFinding(
            makeFinding({
              ruleId: DEPENDENCY_CONFUSION_RULE_IDS.UNSCOPED_PRIVATE_REGISTRY,
              severity: "HIGH",
              fileLocation: file.filename,
              lineNumber: line.number,
              codeSnippet: extractLineSnippet(line.content),
              summary: `Unscoped internal package \`${pkgName}\` in \`${file.filename}\` is used alongside a private npm registry (${ctx.privateNpmHosts[0] ?? ".npmrc"}). Unscoped names can be squatted on the public npm registry with a higher version.`,
              remediationContext: `unscoped package \`${pkgName}\` alongside private registry \`${ctx.privateNpmHosts[0] ?? ".npmrc"}\``,
              sigToken: `${line.number}:${pkgName}`,
              repositoryId,
            }),
            `${DEPENDENCY_CONFUSION_RULE_IDS.UNSCOPED_PRIVATE_REGISTRY}:${file.filename}:${pkgName}`,
          );
        }
      }
    }

    // Dockerfile checks: npm/yarn/pnpm/bun install commands using unmapped scoped packages or unscoped internal packages alongside private registries
    if (kind === "dockerfile") {
      let dockerLinePrivateRegistry = ctx.hasNpmrcPrivateRegistry;
      const linePrivateTokens = new Set<string>(ctx.privateHostTokens);

      for (const vl of ef.visibleLines) {
        if (isCommentLine(vl.content, "dockerfile")) continue;
        const envReg = DOCKER_ENV_NPM_REGISTRY_RE.exec(vl.content);
        if (envReg?.[1] && isPrivateNpmRegistryUrl(envReg[1])) {
          dockerLinePrivateRegistry = true;
          const host = extractHost(envReg[1]);
          if (host) {
            for (const tok of extractOrgTokensFromHost(host)) {
              linePrivateTokens.add(tok);
            }
          }
        }
      }

      const tokenList = Array.from(linePrivateTokens);

      for (const line of targetLines) {
        if (isCommentLine(line.content, "dockerfile")) continue;

        let lineHasPrivateCliRegistry = false;
        const inlineRegMatch = DOCKER_NPM_REGISTRY_FLAG_RE.exec(line.content);
        if (inlineRegMatch?.[1] && isPrivateNpmRegistryUrl(inlineRegMatch[1])) {
          lineHasPrivateCliRegistry = true;
          const host = extractHost(inlineRegMatch[1]);
          if (host) {
            for (const tok of extractOrgTokensFromHost(host)) {
              if (!tokenList.includes(tok)) tokenList.push(tok);
            }
          }
        }

        const inlineMappedScopes = new Set<string>(ctx.mappedScopes);
        DOCKER_NPM_SCOPED_REGISTRY_FLAG_RE.lastIndex = 0;
        let scopedFlag: RegExpExecArray | null;
        while ((scopedFlag = DOCKER_NPM_SCOPED_REGISTRY_FLAG_RE.exec(line.content)) !== null) {
          if (scopedFlag[1]) {
            inlineMappedScopes.add(scopedFlag[1].toLowerCase());
          }
        }

        DOCKER_NPM_INSTALL_RE.lastIndex = 0;
        let installMatch: RegExpExecArray | null;
        while ((installMatch = DOCKER_NPM_INSTALL_RE.exec(line.content)) !== null) {
          const argsText = installMatch[1] ?? "";
          const rawArgs = argsText.trim().split(/\s+/);
          let skipNextArg = false;
          for (const rawArg of rawArgs) {
            const arg = rawArg.replace(/^["']|["']$/g, "");
            if (!arg) continue;
            if (skipNextArg) {
              skipNextArg = false;
              continue;
            }
            if (arg.startsWith("-")) {
              // Flags such as `--registry https://...` or `-w /app` consume the next token.
              if (
                !arg.includes("=") &&
                /^--?(?:registry|prefix|cache|userconfig|cwd|tag)$/.test(arg)
              ) {
                skipNextArg = true;
              }
              continue;
            }
            if (arg.includes("://") || arg.startsWith("/") || arg.startsWith(".")) {
              continue;
            }

            if (arg.startsWith("@")) {
              if (
                filter.isRuleDisabled(DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING)
              ) {
                continue;
              }
              // Strip optional `@version` suffix after slash: `@scope/pkg@1.2.3` -> `@scope/pkg`
              const slashIdx = arg.indexOf("/");
              if (slashIdx <= 1) continue;
              const scope = arg.slice(1, slashIdx).toLowerCase();
              const afterSlash = arg.slice(slashIdx + 1);
              const atVerIdx = afterSlash.indexOf("@");
              const pkgClean =
                atVerIdx > 0
                  ? `@${scope}/${afterSlash.slice(0, atVerIdx)}`
                  : `@${scope}/${afterSlash}`;

              if (!inlineMappedScopes.has(scope) && !WELL_KNOWN_PUBLIC_NPM_SCOPES.has(scope)) {
                pushUniqueFinding(
                  makeFinding({
                    ruleId: DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING,
                    severity: "HIGH",
                    fileLocation: file.filename,
                    lineNumber: line.number,
                    codeSnippet: extractLineSnippet(line.content),
                    summary: `Dockerfile installs scoped package \`${pkgClean}\` without an \`@${scope}:registry=\` mapping (neither \`--@${scope}:registry=\` nor an \`.npmrc\` mapping is present).`,
                    remediationContext: `scoped package \`${pkgClean}\` in \`${file.filename}\` without \`@${scope}:registry=\``,
                    sigToken: `${line.number}:${pkgClean}`,
                    repositoryId,
                  }),
                  `${DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING}:${file.filename}:${pkgClean}`,
                );
              }
            } else if (
              !filter.isRuleDisabled(DEPENDENCY_CONFUSION_RULE_IDS.UNSCOPED_PRIVATE_REGISTRY) &&
              (dockerLinePrivateRegistry || lineHasPrivateCliRegistry)
            ) {
              const atVerIdx = arg.indexOf("@");
              const pkgClean = atVerIdx > 0 ? arg.slice(0, atVerIdx) : arg;
              if (isLikelyInternalUnscopedPackage(pkgClean, tokenList)) {
                pushUniqueFinding(
                  makeFinding({
                    ruleId: DEPENDENCY_CONFUSION_RULE_IDS.UNSCOPED_PRIVATE_REGISTRY,
                    severity: "HIGH",
                    fileLocation: file.filename,
                    lineNumber: line.number,
                    codeSnippet: extractLineSnippet(line.content),
                    summary: `Dockerfile installs unscoped internal package \`${pkgClean}\` alongside a private npm registry. Without an organization scope or single virtual index + lockfile integrity checks, a higher-versioned public package can override it.`,
                    remediationContext: `unscoped package \`${pkgClean}\` in \`${file.filename}\``,
                    sigToken: `${line.number}:${pkgClean}`,
                    repositoryId,
                  }),
                  `${DEPENDENCY_CONFUSION_RULE_IDS.UNSCOPED_PRIVATE_REGISTRY}:${file.filename}:${pkgClean}`,
                );
              }
            }
          }
        }
      }
    }
  }

  return findings;
}
