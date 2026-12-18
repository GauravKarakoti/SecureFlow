/**
 * Deterministic Security Rules for CI Pipeline Definitions (#2839)
 *
 * Inspects pipeline definitions for non-GitHub-Actions CI systems:
 *  - Jenkins (`Jenkinsfile`, `Jenkinsfile.*`, `*.jenkinsfile`)
 *  - CircleCI (`.circleci/config.yml`, `.circleci/config.yaml`)
 *  - Azure Pipelines (`azure-pipelines.yml`, `azure-pipelines.yaml`, `azure-pipelines.*.yml`)
 *  - Travis CI (`.travis.yml`, `.travis.yaml`)
 *
 * Detects:
 *  1. Plaintext credentials in `env`, `environment`, or `variables` blocks
 *  2. Tokens or passwords embedded directly in script lines / CLI steps
 *  3. Unsafe steps such as piping a downloaded script directly into a shell
 *
 * Never fails on invalid syntax and exempts native CI secret-store references
 * (`credentials(...)`, `withCredentials`, `$VAR`, `$(SECRET)`, `${{ variables.* }}`,
 * Travis `secure: "..."`, etc.). Each finding names the file, block, and line.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { isPlaceholder, maskSecretValue, SECRET_FAMILIES } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import type { Severity } from "@/lib/severity";

export type CiPipelineSystem = "jenkins" | "circleci" | "azure-pipelines" | "travis";

export const CI_PIPELINE_SYSTEM_LABELS: Record<CiPipelineSystem, string> = {
  jenkins: "Jenkins",
  circleci: "CircleCI",
  "azure-pipelines": "Azure Pipelines",
  travis: "Travis CI",
};

export const CI_PIPELINE_RULE_IDS = {
  PLAINTEXT_CREDENTIAL: "SEC_CI_PLAINTEXT_CREDENTIAL",
  EMBEDDED_TOKEN_SCRIPT: "SEC_CI_EMBEDDED_TOKEN_SCRIPT",
  UNSAFE_PIPE_TO_SHELL: "SEC_CI_UNSAFE_PIPE_TO_SHELL",
} as const;

export type CiPipelineRuleId = (typeof CI_PIPELINE_RULE_IDS)[keyof typeof CI_PIPELINE_RULE_IDS];

export interface CiPipelineRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface ParsedLine {
  number: number;
  content: string;
  isAdded: boolean;
}

const CREDENTIAL_NAME_PATTERN =
  /(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API[_-]?KEY|APIKEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?KEY|CLIENT[_-]?SECRET|SIGNING[_-]?KEY|CREDENTIAL|BEARER|ENCRYPTION[_-]?KEY|MASTER[_-]?KEY|NPM_TOKEN|DOCKER_PASS(?:WORD)?)/i;

const NON_CREDENTIAL_KEY_ALLOWLIST = new Set([
  "name",
  "group",
  "type",
  "command",
  "script",
  "bash",
  "pwsh",
  "powershell",
  "sh",
  "bat",
  "run",
  "image",
  "executor",
  "working_directory",
  "workingdirectory",
  "description",
  "displayname",
  "condition",
  "context",
  "stage",
  "job",
  "agent",
  "label",
  "when",
  "trigger",
  "pool",
  "vmimage",
  "language",
  "node_js",
  "python",
  "jdk",
  "os",
  "dist",
  "services",
  "cache",
  "paths",
  "key",
  "secure",
  "credentials",
  "credentialsid",
  "variable",
  "usernamevariable",
  "passwordvariable",
  "keyfilevariable",
  "passphrasevariable",
  "readonly",
  "issettable",
  "isoutput",
]);

const EXTRA_TOKEN_PATTERNS: readonly { name: string; pattern: RegExp }[] = [
  { name: "Stripe Secret Key", pattern: /\b(?:sk|rk)_(?:test|live)_[A-Za-z0-9]{12,}\b/ },
  { name: "Stripe Webhook Secret", pattern: /\bwhsec_[A-Za-z0-9]{16,}\b/ },
  {
    name: "OpenAI / Anthropic API Key",
    pattern: /\bsk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{20,}\b/,
  },
  { name: "GitLab Personal Access Token", pattern: /\bglpat-[A-Za-z0-9_-]{16,}\b/ },
  { name: "npm Access Token", pattern: /\bnpm_[A-Za-z0-9]{16,}\b/ },
  { name: "PyPI API Token", pattern: /\bpypi-AgEI[A-Za-z0-9_-]{20,}\b/ },
  { name: "JWT", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
];

/**
 * Detects whether a file path is a supported non-GitHub-Actions CI pipeline definition (#2839).
 */
export function detectCiPipelineSystem(filename: string): CiPipelineSystem | null {
  if (!filename) return null;
  const normalized = filename
    .replace(/\\/g, "/")
    .replace(/^\.?\//, "")
    .toLowerCase();
  if (!normalized || normalized.includes(".github/workflows/")) {
    return null;
  }

  const basename = normalized.split("/").pop() || normalized;

  if (
    basename === "jenkinsfile" ||
    basename.startsWith("jenkinsfile.") ||
    basename.endsWith(".jenkinsfile")
  ) {
    return "jenkins";
  }

  if (
    normalized === ".circleci/config.yml" ||
    normalized === ".circleci/config.yaml" ||
    normalized.endsWith("/.circleci/config.yml") ||
    normalized.endsWith("/.circleci/config.yaml") ||
    /(?:^|\/)\.circleci\/[^/]+\.(?:ya?ml)$/.test(normalized)
  ) {
    return "circleci";
  }

  if (
    basename === "azure-pipelines.yml" ||
    basename === "azure-pipelines.yaml" ||
    /^azure-pipelines\.[a-z0-9._-]+\.(?:ya?ml)$/.test(basename) ||
    /(?:^|\/)\.azure-pipelines\/[^/]+\.(?:ya?ml)$/.test(normalized)
  ) {
    return "azure-pipelines";
  }

  if (basename === ".travis.yml" || basename === ".travis.yaml") {
    return "travis";
  }

  return null;
}

function extractLinesResilient(patchOrContent: string): ParsedLine[] {
  if (!patchOrContent || !patchOrContent.trim()) return [];

  if (patchOrContent.includes("@@")) {
    try {
      const parsed = parseUnifiedPatch(patchOrContent);
      if (parsed.lines.length > 0) {
        return parsed.lines.map((l) => ({
          number: l.number,
          content: l.content,
          isAdded: l.kind === "added",
        }));
      }
    } catch {
      // Fall through to resilient line-by-line extraction if diff header is malformed
    }
  }

  const rawLines = patchOrContent.replace(/\r\n/g, "\n").split("\n");
  const hasDiffPrefix = rawLines.some((l) => l.startsWith("+") || l.startsWith("-"));
  const result: ParsedLine[] = [];
  let lineNum = 1;
  for (const raw of rawLines) {
    if (hasDiffPrefix && (raw.startsWith("+++") || raw.startsWith("---"))) {
      continue;
    }
    if (hasDiffPrefix && raw.startsWith("+")) {
      result.push({ number: lineNum, content: raw.slice(1), isAdded: true });
      lineNum++;
    } else if (hasDiffPrefix && raw.startsWith("-")) {
      continue;
    } else if (hasDiffPrefix && raw.startsWith(" ")) {
      result.push({ number: lineNum, content: raw.slice(1), isAdded: false });
      lineNum++;
    } else {
      result.push({ number: lineNum, content: raw, isAdded: true });
      lineNum++;
    }
  }
  return result;
}

function stripOuterQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith("`") && trimmed.endsWith("`")))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function isPlaceholderLike(value: string, customPlaceholders: readonly string[] = []): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  if (/^<[A-Za-z0-9_.\-\s]+>$/.test(trimmed)) return true;
  if (/^(?:true|false|yes|no|on|off|null|undefined|\d+(?:\.\d+)?)$/i.test(trimmed)) return true;
  return false;
}

/**
 * Recognizes references to each CI system's native secret store or runtime env lookup
 * so legitimate secret bindings are never flagged (#2839).
 */
export function isCiSecretStoreReference(value: string, system: CiPipelineSystem): boolean {
  const trimmed = stripOuterQuotes(value);
  if (!trimmed) return true;

  // Common shell / template env references across CI providers
  if (/^\$(?:\{[A-Za-z0-9_.]+\}|[A-Za-z_][A-Za-z0-9_]*)$/.test(trimmed)) {
    return true;
  }

  // Percent-style env reference (%SECRET%)
  if (/^%[A-Za-z_][A-Za-z0-9_]*%$/.test(trimmed)) {
    return true;
  }

  // Jenkins credentials('id') and env/params references
  if (system === "jenkins") {
    if (
      /^credentials\s*\(\s*['"][^'"]+['"]\s*\)$/i.test(trimmed) ||
      /^\$\{?(?:env|params|credentials)\.[A-Za-z0-9_.]+\}?$/i.test(trimmed) ||
      /^withCredentials\b/i.test(trimmed)
    ) {
      return true;
    }
  }

  // CircleCI pipeline / template parameters
  if (system === "circleci") {
    if (/^<<\s*(?:pipeline|parameters)\.[A-Za-z0-9_.-]+\s*>>$/.test(trimmed)) {
      return true;
    }
  }

  // Azure Pipelines macro $(SECRET), runtime $[variables.SECRET], compile-time ${{ variables.SECRET }}
  if (system === "azure-pipelines") {
    if (
      /^\$\([A-Za-z0-9_.-]+\)$/.test(trimmed) ||
      /^\$\{\{\s*(?:variables|parameters)\.[A-Za-z0-9_.-]+\s*\}\}$/.test(trimmed) ||
      /^\$\[\s*(?:variables|dependencies)\.[A-Za-z0-9_.-]+\s*\]$/.test(trimmed)
    ) {
      return true;
    }
  }

  // Travis CI encrypted secure blob or TRAVIS_* env lookup
  if (system === "travis") {
    if (/^secure\s*:/i.test(trimmed)) {
      return true;
    }
  }

  // Also skip values composed solely of variable substitutions (e.g. "${USER}:${PASS}")
  const withoutRefs = trimmed
    .replace(/\$\{[A-Za-z0-9_.]+\}/g, "")
    .replace(/\$\([A-Za-z0-9_.-]+\)/g, "")
    .replace(/\$\{\{[^}]+\}\}/g, "")
    .replace(/<<\s*[A-Za-z0-9_.-]+\s*>>/g, "")
    .replace(/\$[A-Za-z_][A-Za-z0-9_]*/g, "")
    .replace(/%[A-Za-z_][A-Za-z0-9_]*%/g, "")
    .replace(/[\s:/._-]/g, "");
  if (!withoutRefs) {
    return true;
  }

  return false;
}

function detectStrongSecret(value: string): { name: string; matched: string } | null {
  for (const family of SECRET_FAMILIES) {
    if (family.id === "quoted-secret-assignment") continue;
    const flags = family.pattern.flags.replace("g", "");
    const re = new RegExp(family.pattern.source, flags);
    const match = re.exec(value);
    if (match) {
      return { name: family.name, matched: match[0] };
    }
  }
  for (const extra of EXTRA_TOKEN_PATTERNS) {
    const match = extra.pattern.exec(value);
    if (match) {
      return { name: extra.name, matched: match[0] };
    }
  }
  const bearerMatch = /\bBearer\s+([A-Za-z0-9\-._~+/]{12,}=*)/i.exec(value);
  if (bearerMatch && bearerMatch[1] && !bearerMatch[1].startsWith("$")) {
    return { name: "Bearer Token", matched: bearerMatch[1] };
  }
  const urlCredMatch =
    /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/([^/\s:@]+):([^/\s@]+)@/i.exec(
      value,
    );
  if (urlCredMatch && urlCredMatch[2] && !/^[$%<{]/.test(urlCredMatch[2])) {
    return { name: "URL with Embedded Credentials", matched: urlCredMatch[2] };
  }
  return null;
}

const UNSAFE_PIPE_PATTERNS: readonly { pattern: RegExp; detail: string }[] = [
  {
    pattern:
      /\b(?:curl|wget|fetch)\b[^\r\n|]*\|\s*(?:sudo\s+(?:-[A-Za-z]+\s+)*)?(?:(?:\/usr\/bin\/env\s+)?(?:\/usr)?\/?(?:bin\/)?(?:sh|bash|zsh|dash|ash|ksh|python[23]?|perl|ruby))\b/i,
    detail: "piping a downloaded remote script directly into a shell or interpreter",
  },
  {
    pattern: /\b(?:sh|bash|zsh)\s+-c\s+["']?\$\((?:curl|wget|fetch)\b[^)]+\)/i,
    detail: "executing downloaded remote output inside a shell -c command",
  },
  {
    pattern: /\beval\s+["']?\$\((?:curl|wget|fetch)\b[^)]+\)/i,
    detail: "passing downloaded remote content directly to eval",
  },
  {
    pattern: /\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget|fetch)\b[^)]+\)/i,
    detail: "executing downloaded remote output via process substitution",
  },
  {
    pattern:
      /\b(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^\r\n|]*\|\s*(?:iex|Invoke-Expression)\b/i,
    detail: "piping downloaded PowerShell content into Invoke-Expression",
  },
  {
    pattern: /\b(?:iex|Invoke-Expression)\s*\([^)]*DownloadString\s*\(/i,
    detail: "executing downloaded script via WebClient.DownloadString and Invoke-Expression",
  },
];

function detectUnsafePipeToShell(line: string): string | null {
  for (const item of UNSAFE_PIPE_PATTERNS) {
    if (item.pattern.test(line)) {
      return item.detail;
    }
  }
  return null;
}

function detectEmbeddedScriptToken(
  line: string,
  system: CiPipelineSystem,
  customPlaceholders: readonly string[] = [],
): { token: string; reason: string } | null {
  // Strip any ci secret-store refs before checking generic CLI credential flags
  const strong = detectStrongSecret(line);
  if (
    strong &&
    !isCiSecretStoreReference(strong.matched, system) &&
    !isPlaceholderLike(strong.matched, customPlaceholders)
  ) {
    return {
      token: strong.matched,
      reason: `embedded ${strong.name} in script step`,
    };
  }

  // CLI flags that pass plaintext secrets/tokens directly in script lines
  const cliFlagPatterns: Array<{ re: RegExp; label: string }> = [
    {
      re: /\b(?:docker|podman|helm|gh|az|npm|twine|pip|conan|nuget)\b[^\r\n]*(?:--password|-p|--token|--api-key)\s*=?\s*(["']?)([^\s"']{6,})\1/i,
      label: "CLI credential flag argument",
    },
    {
      re: /\bcurl\b[^\r\n]*(?:--user|-u)\s+(["']?)[^:\s"']+:([^\s"']{4,})\1/i,
      label: "curl basic-auth password",
    },
    {
      re: /\bnpm\s+config\s+set\b[^\r\n]*:_authToken\s*=\s*(["']?)([^\s"']{6,})\1/i,
      label: "npm _authToken literal",
    },
    {
      re: /(?:^|[;&|]\s*|&&\s*|\bexport\s+)([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|AUTH_KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*(["']?)([^\s"'`;|&]{6,})\2/i,
      label: "inline shell secret assignment",
    },
  ];

  for (const item of cliFlagPatterns) {
    const m = item.re.exec(line);
    if (!m) continue;
    const candidate = m[m.length - 1] || "";
    if (!candidate) continue;
    if (isCiSecretStoreReference(candidate, system)) continue;
    if (isPlaceholderLike(candidate, customPlaceholders)) continue;
    // Skip flags accidentally matched as password argument (e.g. `docker run -p 8080:80` or `-p` followed by another flag)
    if (candidate.startsWith("-")) continue;
    if (/^\d+(?::\d+)*$/.test(candidate)) continue;
    return {
      token: candidate,
      reason: item.label,
    };
  }

  return null;
}

function buildMaskedSnippet(rawLine: string, secretToMask?: string): string {
  let safe = rawLine.trim();
  if (secretToMask && safe.includes(secretToMask)) {
    safe = safe.split(secretToMask).join(maskSecretValue(secretToMask));
  }
  return maskFindingText(safe);
}

interface InternalCiFinding {
  ruleId: CiPipelineRuleId;
  severity: Severity;
  title: string;
  blockName: string;
  line: number;
  codeSnippet: string;
  detail: string;
  remediation: string;
}

function inspectJenkinsLines(
  lines: readonly ParsedLine[],
  customPlaceholders: readonly string[],
): InternalCiFinding[] {
  const findings: InternalCiFinding[] = [];
  const blockStack: Array<{ name: string; depth: number }> = [];
  let braceDepth = 0;
  let pendingBlockName: string | null = null;
  let multilineDelim: string | null = null;
  let inMultilineScript = false;

  const currentBlockName = (): string => {
    if (blockStack.length > 0) {
      return blockStack.map((b) => b.name).join(" > ");
    }
    return "pipeline";
  };

  const isInBlock = (target: string): boolean =>
    blockStack.some((b) => b.name.toLowerCase().startsWith(target.toLowerCase()));

  for (const line of lines) {
    const trimmed = line.content.trim();
    if (!trimmed) continue;

    // Skip single-line Groovy comments unless inside multiline string
    if (
      !multilineDelim &&
      (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*"))
    ) {
      continue;
    }

    // Track multiline Groovy string delimiters (""" or ''')
    if (!multilineDelim) {
      const tripleMatch = /\b(?:sh|bat|powershell|pwsh)\b[^\r\n]*("""|''')/.exec(trimmed);
      if (tripleMatch) {
        const delim = tripleMatch[1]!;
        const afterOpen = trimmed.slice(tripleMatch.index + tripleMatch[0].length);
        if (!afterOpen.includes(delim)) {
          multilineDelim = delim;
          inMultilineScript = true;
        }
      }
    } else {
      if (trimmed.includes(multilineDelim)) {
        multilineDelim = null;
        inMultilineScript = false;
        continue;
      }
    }

    // Update brace block stack (outside multiline string)
    if (!multilineDelim) {
      const blockHeaderMatch =
        /^(pipeline|stages|steps|environment|script|post|always|failure|success|options|parameters|triggers|tools|stage\s*\([^)]+\)|withEnv\s*\([^)]+\)|withCredentials\s*\([^)]+\))\s*(\{)?$/.exec(
          trimmed,
        );
      const inlineHeaderMatch =
        /^(pipeline|stages|steps|environment|script|post|stage\s*\([^)]+\)|withEnv\s*\([^)]+\)|withCredentials\s*\([^)]+\))\s*\{/.exec(
          trimmed,
        );
      if (inlineHeaderMatch) {
        pendingBlockName = inlineHeaderMatch[1]!.replace(/\s+/g, " ");
      } else if (blockHeaderMatch) {
        pendingBlockName = blockHeaderMatch[1]!.replace(/\s+/g, " ");
      }

      // Count non-string braces roughly
      const scrubbedForBraces = trimmed
        .replace(/'(?:\\.|[^'\\])*'/g, "")
        .replace(/"(?:\\.|[^"\\])*"/g, "");

      for (const ch of scrubbedForBraces) {
        if (ch === "{") {
          braceDepth++;
          blockStack.push({
            name: pendingBlockName || `block`,
            depth: braceDepth,
          });
          pendingBlockName = null;
        } else if (ch === "}") {
          while (blockStack.length > 0 && blockStack[blockStack.length - 1]!.depth >= braceDepth) {
            blockStack.pop();
          }
          braceDepth = Math.max(0, braceDepth - 1);
        }
      }
    }

    if (!line.isAdded) continue;

    const blockLabel = currentBlockName();

    // 1. Plaintext credentials inside environment { ... } or withEnv([...])
    if (isInBlock("environment") || isInBlock("withEnv") || /\bwithEnv\s*\(/.test(trimmed)) {
      // Check both `VAR = 'value'` and `withEnv(['VAR=value'])`
      const assignPairs: Array<{ key: string; rawVal: string }> = [];
      const groovyAssign = /^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/.exec(trimmed);
      if (groovyAssign) {
        assignPairs.push({ key: groovyAssign[1]!, rawVal: groovyAssign[2]! });
      }
      const withEnvRegex = /['"]([A-Za-z_][A-Za-z0-9_]*)=([^'"]+)['"]/g;
      let weMatch: RegExpExecArray | null;
      while ((weMatch = withEnvRegex.exec(trimmed)) !== null) {
        assignPairs.push({ key: weMatch[1]!, rawVal: weMatch[2]! });
      }

      for (const pair of assignPairs) {
        const cleanedVal = stripOuterQuotes(pair.rawVal.replace(/,$/, ""));
        if (
          isCiSecretStoreReference(cleanedVal, "jenkins") ||
          isPlaceholderLike(cleanedVal, customPlaceholders)
        ) {
          continue;
        }
        const strong = detectStrongSecret(cleanedVal);
        const keyLooksSecret =
          !NON_CREDENTIAL_KEY_ALLOWLIST.has(pair.key.toLowerCase()) &&
          CREDENTIAL_NAME_PATTERN.test(pair.key);

        if (strong || keyLooksSecret) {
          const secretToMask = strong?.matched || cleanedVal;
          findings.push({
            ruleId: CI_PIPELINE_RULE_IDS.PLAINTEXT_CREDENTIAL,
            severity: "HIGH",
            title: `Plaintext CI Credential (${pair.key})`,
            blockName: blockLabel,
            line: line.number,
            codeSnippet: buildMaskedSnippet(line.content, secretToMask),
            detail: `Plaintext credential "${pair.key}" is hardcoded in Jenkins "${blockLabel}" instead of using Jenkins Credentials.`,
            remediation: `Store "${pair.key}" in Jenkins Credentials Manager and bind it via credentials('...') or withCredentials([...]).`,
          });
        }
      }
    }

    // 2. Script steps (`sh`, `bat`, `powershell`, `pwsh`, or multiline script block)
    const isScriptStepLine =
      inMultilineScript ||
      isInBlock("script") ||
      /^\s*(?:sh|bat|powershell|pwsh)\b/.test(line.content);

    if (isScriptStepLine && !isInBlock("withCredentials")) {
      const scriptBlock =
        /^\s*(sh|bat|powershell|pwsh)\b/.exec(line.content) && !blockLabel.endsWith("sh")
          ? `${blockLabel} > ${/^\s*(sh|bat|powershell|pwsh)\b/.exec(line.content)![1]}`
          : blockLabel;

      const pipeDetail = detectUnsafePipeToShell(trimmed);
      if (pipeDetail) {
        findings.push({
          ruleId: CI_PIPELINE_RULE_IDS.UNSAFE_PIPE_TO_SHELL,
          severity: "HIGH",
          title: "Unsafe Remote Script Execution in CI Step",
          blockName: scriptBlock,
          line: line.number,
          codeSnippet: buildMaskedSnippet(line.content),
          detail: `Unsafe CI step detected (${pipeDetail}) without integrity verification.`,
          remediation:
            "Download scripts first, verify SHA-256 checksums or PGP signatures, and execute pinned local scripts.",
        });
      }

      const embedded = detectEmbeddedScriptToken(trimmed, "jenkins", customPlaceholders);
      if (embedded) {
        findings.push({
          ruleId: CI_PIPELINE_RULE_IDS.EMBEDDED_TOKEN_SCRIPT,
          severity: "HIGH",
          title: "Hardcoded Token Embedded in CI Script",
          blockName: scriptBlock,
          line: line.number,
          codeSnippet: buildMaskedSnippet(line.content, embedded.token),
          detail: `Detected ${embedded.reason} inside a Jenkins script step.`,
          remediation:
            "Move the credential into Jenkins Credentials Manager and pass it via withCredentials(...) or credentials('...').",
        });
      }
    }
  }

  return findings;
}

function stripYamlInlineComment(rawValue: string): string {
  const trimmed = rawValue.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed;
  }
  return trimmed.replace(/\s+#.*$/, "").trim();
}

function inspectYamlPipelineLines(
  system: Exclude<CiPipelineSystem, "jenkins">,
  lines: readonly ParsedLine[],
  customPlaceholders: readonly string[],
): InternalCiFinding[] {
  const findings: InternalCiFinding[] = [];
  const stack: Array<{ indent: number; key: string }> = [];
  let multilineBlock: { parentIndent: number; key: string; blockPath: string } | null = null;
  let pendingAzureVar: { indent: number; name: string } | null = null;

  const isInContext = (keywords: readonly string[]): boolean =>
    stack.some((entry) => keywords.includes(entry.key.toLowerCase()));

  const buildBlockPath = (fallback = "root"): string =>
    stack.length > 0 ? stack.map((s) => s.key).join(".") : fallback;

  for (const line of lines) {
    const raw = line.content;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    const indentMatch = /^(\s*)/.exec(raw);
    const indent = indentMatch ? indentMatch[1]!.replace(/\t/g, "  ").length : 0;

    // Handle active multiline scalar (e.g. `command: |`, `script: |`, `bash: |`)
    if (multilineBlock) {
      if (indent > multilineBlock.parentIndent) {
        if (line.isAdded) {
          const pipeDetail = detectUnsafePipeToShell(trimmed);
          if (pipeDetail) {
            findings.push({
              ruleId: CI_PIPELINE_RULE_IDS.UNSAFE_PIPE_TO_SHELL,
              severity: "HIGH",
              title: "Unsafe Remote Script Execution in CI Step",
              blockName: multilineBlock.blockPath,
              line: line.number,
              codeSnippet: buildMaskedSnippet(raw),
              detail: `Unsafe CI step detected (${pipeDetail}) without integrity verification.`,
              remediation:
                "Download remote scripts to a file, verify checksums or signatures, and invoke explicitly.",
            });
          }

          const embedded = detectEmbeddedScriptToken(trimmed, system, customPlaceholders);
          if (embedded) {
            findings.push({
              ruleId: CI_PIPELINE_RULE_IDS.EMBEDDED_TOKEN_SCRIPT,
              severity: "HIGH",
              title: "Hardcoded Token Embedded in CI Script",
              blockName: multilineBlock.blockPath,
              line: line.number,
              codeSnippet: buildMaskedSnippet(raw, embedded.token),
              detail: `Detected ${embedded.reason} inside CI script block.`,
              remediation: `Store credentials in the ${CI_PIPELINE_SYSTEM_LABELS[system]} secret store and reference via environment variables.`,
            });
          }
        }
        continue;
      } else {
        multilineBlock = null;
      }
    }

    // Pop stack entries whose indent >= current line indent
    // Note: treat `- key: val` as indent + 2 when key/value follows `- `
    const isListItem = trimmed.startsWith("- ");
    const effectiveLine = isListItem ? trimmed.slice(2).trim() : trimmed;
    const effectiveIndent = isListItem ? indent + 2 : indent;

    if (!isListItem) {
      while (stack.length > 0 && stack[stack.length - 1]!.indent >= indent) {
        stack.pop();
      }
      if (pendingAzureVar && indent <= pendingAzureVar.indent) {
        pendingAzureVar = null;
      }
    } else {
      while (stack.length > 0 && stack[stack.length - 1]!.indent > indent) {
        stack.pop();
      }
      if (pendingAzureVar && effectiveIndent <= pendingAzureVar.indent) {
        pendingAzureVar = null;
      }
    }

    // Parse YAML `key: value` or `key:`
    const kvMatch = /^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/.exec(effectiveLine);
    if (kvMatch) {
      const key = kvMatch[1]!;
      const lowerKey = key.toLowerCase();
      const rawVal = stripYamlInlineComment(kvMatch[2] || "");

      // Opening a nested mapping/sequence or multiline scalar
      if (!rawVal || rawVal === "|" || rawVal === ">" || rawVal === "|-" || rawVal === ">-") {
        stack.push({ indent: effectiveIndent, key });
        if (
          rawVal &&
          (rawVal.startsWith("|") || rawVal.startsWith(">")) &&
          [
            "command",
            "script",
            "bash",
            "pwsh",
            "powershell",
            "run",
            "before_script",
            "after_script",
            "before_install",
            "install",
            "after_success",
            "before_deploy",
          ].includes(lowerKey)
        ) {
          multilineBlock = {
            parentIndent: indent,
            key: lowerKey,
            blockPath: buildBlockPath(),
          };
        }
        continue;
      }

      // Azure Pipelines list-item variables (`- name: FOO` + `value: bar`)
      if (system === "azure-pipelines" && isInContext(["variables"])) {
        if (lowerKey === "name") {
          pendingAzureVar = {
            indent,
            name: stripOuterQuotes(rawVal),
          };
          continue;
        }
        if (lowerKey === "group") {
          pendingAzureVar = null;
          continue;
        }
        if (lowerKey === "value" && pendingAzureVar) {
          const varName = pendingAzureVar.name;
          pendingAzureVar = null;
          if (!line.isAdded) continue;
          const cleaned = stripOuterQuotes(rawVal);
          if (
            !isCiSecretStoreReference(cleaned, system) &&
            !isPlaceholderLike(cleaned, customPlaceholders)
          ) {
            const strong = detectStrongSecret(cleaned);
            const nameLooksSecret =
              !NON_CREDENTIAL_KEY_ALLOWLIST.has(varName.toLowerCase()) &&
              CREDENTIAL_NAME_PATTERN.test(varName);
            if (strong || nameLooksSecret) {
              const secretToMask = strong?.matched || cleaned;
              findings.push({
                ruleId: CI_PIPELINE_RULE_IDS.PLAINTEXT_CREDENTIAL,
                severity: "HIGH",
                title: `Plaintext CI Variable (${varName})`,
                blockName: buildBlockPath("variables"),
                line: line.number,
                codeSnippet: buildMaskedSnippet(raw, secretToMask),
                detail: `Plaintext credential "${varName}" is defined in Azure Pipelines "${buildBlockPath("variables")}" instead of a secret variable group or Key Vault.`,
                remediation: `Move "${varName}" into a secret variable group or Azure Key Vault and reference it with $(${varName}).`,
              });
            }
          }
          continue;
        }
      }

      // Inline script step keys (`command: ...`, `script: ...`, `bash: ...`, `pwsh: ...`, `powershell: ...`)
      if (
        ["command", "script", "bash", "pwsh", "powershell", "run"].includes(lowerKey) ||
        isInContext([
          "before_script",
          "after_script",
          "before_install",
          "install",
          "after_success",
          "before_deploy",
        ])
      ) {
        if (line.isAdded) {
          const stepBlock = `${buildBlockPath()}.${key}`;
          const pipeDetail = detectUnsafePipeToShell(rawVal);
          if (pipeDetail) {
            findings.push({
              ruleId: CI_PIPELINE_RULE_IDS.UNSAFE_PIPE_TO_SHELL,
              severity: "HIGH",
              title: "Unsafe Remote Script Execution in CI Step",
              blockName: stepBlock,
              line: line.number,
              codeSnippet: buildMaskedSnippet(raw),
              detail: `Unsafe CI step detected (${pipeDetail}) without integrity verification.`,
              remediation:
                "Download remote scripts to a file, verify checksums or signatures, and invoke explicitly.",
            });
          }

          const embedded = detectEmbeddedScriptToken(rawVal, system, customPlaceholders);
          if (embedded) {
            findings.push({
              ruleId: CI_PIPELINE_RULE_IDS.EMBEDDED_TOKEN_SCRIPT,
              severity: "HIGH",
              title: "Hardcoded Token Embedded in CI Script",
              blockName: stepBlock,
              line: line.number,
              codeSnippet: buildMaskedSnippet(raw, embedded.token),
              detail: `Detected ${embedded.reason} inside CI script step.`,
              remediation: `Store credentials in the ${CI_PIPELINE_SYSTEM_LABELS[system]} secret store and reference via environment variables.`,
            });
          }
        }
        continue;
      }

      // Exempt Travis `secure:` entries & other CI secret-store declarations
      if (lowerKey === "secure") {
        continue;
      }

      // Plaintext credential in `env` / `environment` / `variables`
      if (
        line.isAdded &&
        isInContext(["env", "environment", "variables", "global", "matrix", "auth"])
      ) {
        const cleaned = stripOuterQuotes(rawVal);
        if (
          isCiSecretStoreReference(cleaned, system) ||
          isPlaceholderLike(cleaned, customPlaceholders)
        ) {
          continue;
        }
        const strong = detectStrongSecret(cleaned);
        const keyLooksSecret =
          !NON_CREDENTIAL_KEY_ALLOWLIST.has(lowerKey) && CREDENTIAL_NAME_PATTERN.test(key);
        if (strong || keyLooksSecret) {
          const secretToMask = strong?.matched || cleaned;
          const blockPath = buildBlockPath("env");
          findings.push({
            ruleId: CI_PIPELINE_RULE_IDS.PLAINTEXT_CREDENTIAL,
            severity: "HIGH",
            title: `Plaintext CI Credential (${key})`,
            blockName: blockPath,
            line: line.number,
            codeSnippet: buildMaskedSnippet(raw, secretToMask),
            detail: `Plaintext credential "${key}" is hardcoded in "${blockPath}".`,
            remediation: `Move "${key}" into the ${CI_PIPELINE_SYSTEM_LABELS[system]} secret store and reference it securely.`,
          });
        }
      }
      continue;
    }

    // Parse YAML list items (`- KEY=VALUE` in env blocks or `- cmd ...` in script blocks)
    if (isListItem && line.isAdded) {
      const envEqMatch = /^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/.exec(effectiveLine);
      if (envEqMatch && isInContext(["env", "environment", "variables", "global", "matrix"])) {
        const varKey = envEqMatch[1]!;
        const cleaned = stripOuterQuotes(stripYamlInlineComment(envEqMatch[2]!));
        if (
          !isCiSecretStoreReference(cleaned, system) &&
          !isPlaceholderLike(cleaned, customPlaceholders)
        ) {
          const strong = detectStrongSecret(cleaned);
          const keyLooksSecret = CREDENTIAL_NAME_PATTERN.test(varKey);
          if (strong || keyLooksSecret) {
            const secretToMask = strong?.matched || cleaned;
            const blockPath = buildBlockPath("env");
            findings.push({
              ruleId: CI_PIPELINE_RULE_IDS.PLAINTEXT_CREDENTIAL,
              severity: "HIGH",
              title: `Plaintext CI Credential (${varKey})`,
              blockName: blockPath,
              line: line.number,
              codeSnippet: buildMaskedSnippet(raw, secretToMask),
              detail: `Plaintext credential "${varKey}" is hardcoded in "${blockPath}".`,
              remediation: `Move "${varKey}" into the ${CI_PIPELINE_SYSTEM_LABELS[system]} secret store instead of committing plaintext credentials.`,
            });
          }
        }
        continue;
      }

      if (
        isInContext([
          "script",
          "before_script",
          "after_script",
          "before_install",
          "install",
          "after_success",
          "before_deploy",
          "steps",
          "run",
        ])
      ) {
        const blockPath = buildBlockPath("script");
        const pipeDetail = detectUnsafePipeToShell(effectiveLine);
        if (pipeDetail) {
          findings.push({
            ruleId: CI_PIPELINE_RULE_IDS.UNSAFE_PIPE_TO_SHELL,
            severity: "HIGH",
            title: "Unsafe Remote Script Execution in CI Step",
            blockName: blockPath,
            line: line.number,
            codeSnippet: buildMaskedSnippet(raw),
            detail: `Unsafe CI step detected (${pipeDetail}) without integrity verification.`,
            remediation:
              "Download remote scripts to a file, verify checksums or signatures, and execute explicitly.",
          });
        }

        const embedded = detectEmbeddedScriptToken(effectiveLine, system, customPlaceholders);
        if (embedded) {
          findings.push({
            ruleId: CI_PIPELINE_RULE_IDS.EMBEDDED_TOKEN_SCRIPT,
            severity: "HIGH",
            title: "Hardcoded Token Embedded in CI Script",
            blockName: blockPath,
            line: line.number,
            codeSnippet: buildMaskedSnippet(raw, embedded.token),
            detail: `Detected ${embedded.reason} inside CI script step.`,
            remediation: `Store credentials in the ${CI_PIPELINE_SYSTEM_LABELS[system]} secret store and reference via environment variables.`,
          });
        }
      }
    }
  }

  return findings;
}

/**
 * Evaluates all changed files deterministically for CI pipeline security issues
 * in Jenkinsfile, CircleCI, Azure Pipelines, and Travis CI (#2839).
 */
export function runCiPipelineSecurityRules(
  fileChanges: readonly FileChange[],
  options: CiPipelineRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) {
    return [];
  }

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("ciPipelines") ||
    disabledSet.has("ci-pipelines") ||
    disabledSet.has("ciPipeline") ||
    disabledSet.has("ci-pipeline")
  ) {
    return [];
  }

  const customPlaceholders = options.customPlaceholders ?? [];
  const repositoryId = options.repositoryId || "default-repo";
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    const system = detectCiPipelineSystem(file.filename);
    if (!system) continue;

    const source = file.patch && file.patch.trim() ? file.patch : file.content;
    if (!source || !source.trim()) continue;

    const parsedLines = extractLinesResilient(source);
    if (parsedLines.length === 0) continue;

    const rawFindings =
      system === "jenkins"
        ? inspectJenkinsLines(parsedLines, customPlaceholders)
        : inspectYamlPipelineLines(system, parsedLines, customPlaceholders);

    const systemLabel = CI_PIPELINE_SYSTEM_LABELS[system];
    for (const item of rawFindings) {
      if (disabledSet.has(item.ruleId)) continue;

      const dedupKey = `${file.filename}:${item.line}:${item.ruleId}:${item.title}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      const langInfo = detectFileLanguage(file.filename, item.codeSnippet);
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

      // AC3: Each finding explicitly names the file, block, and line.
      const description = `[${systemLabel}] ${item.detail} File: ${file.filename}, Block: ${item.blockName}, Line: ${item.line}.`;

      findings.push({
        type: item.title,
        severity: item.severity,
        description,
        remediation: item.remediation,
        fileLocation: file.filename,
        lineStart: item.line,
        lineEnd: item.line,
        codeSnippet: item.codeSnippet,
        fingerprint: baseFingerprint,
        dynamicFingerprint: dynFp.fingerprint,
        matchedSignatures: [item.ruleId, `ci-pipeline-${system}`],
        confidence: "HIGH",
        confidenceReason: `Deterministic ${systemLabel} pipeline check (${item.ruleId}) in block "${item.blockName}" at ${file.filename}:${item.line}`,
        language: langInfo.language,
      });
    }
  }

  return findings;
}
