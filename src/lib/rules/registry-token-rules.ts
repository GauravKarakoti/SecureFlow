/**
 * Deterministic Package & Container Registry Publish Token Rules (#2992)
 *
 * Detects leaked publish credentials across source files and registry configs
 * (`.pypirc`, `.gem/credentials`, `NuGet.config`, `.cargo/credentials*`, `auth.json`):
 *  1. PyPI upload tokens (`pypi-...` or `.pypirc` `password`) (`SEC_REGISTRY_PYPI_TOKEN`)
 *  2. RubyGems API keys (`rubygems_...` or `.gem/credentials` `:rubygems_api_key:`) (`SEC_REGISTRY_RUBYGEMS_KEY`)
 *  3. NuGet API keys (`oy2...`, `NUGET_API_KEY`, `NuGet.config` `ClearTextPassword`) (`SEC_REGISTRY_NUGET_KEY`)
 *  4. crates.io tokens (`cio...`, `CARGO_REGISTRY_TOKEN`, `CRATES_IO_TOKEN`) (`SEC_REGISTRY_CRATES_IO_TOKEN`)
 *  5. Docker Hub PATs (`dckr_pat_...`, `DOCKER_HUB_TOKEN`, `DOCKER_PASSWORD`) (`SEC_REGISTRY_DOCKER_HUB_TOKEN`)
 *  6. Packagist tokens (`PACKAGIST_TOKEN`, `PACKAGIST_API_TOKEN`, `composer` / `auth.json` bearer) (`SEC_REGISTRY_PACKAGIST_TOKEN`)
 *
 * Every finding is tagged with `category: "supply-chain"` and `[supply-chain]`,
 * ignores placeholder/template tokens, and masks credential values.
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const REGISTRY_TOKEN_RULE_IDS = {
  PYPI_TOKEN: "SEC_REGISTRY_PYPI_TOKEN",
  RUBYGEMS_KEY: "SEC_REGISTRY_RUBYGEMS_KEY",
  NUGET_KEY: "SEC_REGISTRY_NUGET_KEY",
  CRATES_IO_TOKEN: "SEC_REGISTRY_CRATES_IO_TOKEN",
  DOCKER_HUB_TOKEN: "SEC_REGISTRY_DOCKER_HUB_TOKEN",
  PACKAGIST_TOKEN: "SEC_REGISTRY_PACKAGIST_TOKEN",
} as const;

export type RegistryTokenRuleId =
  (typeof REGISTRY_TOKEN_RULE_IDS)[keyof typeof REGISTRY_TOKEN_RULE_IDS];

export const SUPPLY_CHAIN_CATEGORY = "supply-chain";

export interface RegistryTokenRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface RegistryRuleSpec {
  ruleId: RegistryTokenRuleId;
  registryName: string;
  tokenLabel: string;
  severity: Severity;
  /** Regex matching directly anywhere in source or config files (capture group 1 = secret). */
  universalPatterns: readonly RegExp[];
  /** Patterns run only when file path/content matches registry config context (`configFileMatch`). */
  configMatcher?: (normPath: string, fileText: string) => boolean;
  configPatterns?: readonly RegExp[];
}

const REGISTRY_SPECS: readonly RegistryRuleSpec[] = [
  {
    ruleId: REGISTRY_TOKEN_RULE_IDS.PYPI_TOKEN,
    registryName: "PyPI",
    tokenLabel: "PyPI Upload API Token",
    severity: "CRITICAL",
    universalPatterns: [
      /\b(pypi-[A-Za-z0-9_-]{24,})\b/g,
      /\b(?:PYPI_API_TOKEN|PYPI_PASSWORD|TWINE_PASSWORD)["']?\s*[:=]\s*["']?([^\s"'\r\n]{12,})["']?/gi,
    ],
    configMatcher: (normPath) => /(?:^|\/)\.pypirc$/i.test(normPath),
    configPatterns: [/^\s*password\s*[:=]\s*["']?([^\s"'\r\n#]{8,})["']?/gi],
  },
  {
    ruleId: REGISTRY_TOKEN_RULE_IDS.RUBYGEMS_KEY,
    registryName: "RubyGems",
    tokenLabel: "RubyGems API Key",
    severity: "CRITICAL",
    universalPatterns: [
      /\b(rubygems_[a-f0-9]{32,})\b/g,
      /\b(?:RUBYGEMS_API_KEY|GEM_HOST_API_KEY)["']?\s*[:=]\s*["']?([^\s"'\r\n]{12,})["']?/gi,
    ],
    configMatcher: (normPath) => /(?:^|\/)\.gem\/credentials$/i.test(normPath),
    configPatterns: [/^\s*:?rubygems_api_key:\s*["']?([^\s"'\r\n#]{8,})["']?/gi],
  },
  {
    ruleId: REGISTRY_TOKEN_RULE_IDS.NUGET_KEY,
    registryName: "NuGet",
    tokenLabel: "NuGet Publish API Key",
    severity: "CRITICAL",
    universalPatterns: [
      /\b(oy2[a-z0-9]{38,})\b/g,
      /\b(?:NUGET_API_KEY|NUGET_AUTH_TOKEN)["']?\s*[:=]\s*["']?([^\s"'\r\n]{12,})["']?/gi,
      /\bnuget\s+push\b[^\r\n]*?(?:-ApiKey|--api-key)\s+["']?([^\s"'\r\n]{12,})["']?/gi,
    ],
    configMatcher: (normPath) => /(?:^|\/)nuget\.config$/i.test(normPath),
    configPatterns: [
      /<add\b[^>]*\bkey\s*=\s*["']ClearTextPassword["'][^>]*\bvalue\s*=\s*["']([^"'\r\n]{6,})["']/gi,
      /<add\b[^>]*\bvalue\s*=\s*["']([^"'\r\n]{6,})["'][^>]*\bkey\s*=\s*["']ClearTextPassword["']/gi,
      /<add\b[^>]*\bkey\s*=\s*["']https:\/\/api\.nuget\.org[^"']*["'][^>]*\bvalue\s*=\s*["']([^"'\r\n]{10,})["']/gi,
    ],
  },
  {
    ruleId: REGISTRY_TOKEN_RULE_IDS.CRATES_IO_TOKEN,
    registryName: "crates.io",
    tokenLabel: "crates.io Publish Token",
    severity: "CRITICAL",
    universalPatterns: [
      /\b(cio[A-Za-z0-9]{24,})\b/g,
      /\b(?:CARGO_REGISTRY_TOKEN|CRATES_IO_TOKEN)["']?\s*[:=]\s*["']?([^\s"'\r\n]{12,})["']?/gi,
    ],
    configMatcher: (normPath) => /(?:^|\/)\.cargo\/credentials(?:\.toml)?$/i.test(normPath),
    configPatterns: [/^\s*token\s*=\s*["']([^"'\r\n]{12,})["']/gi],
  },
  {
    ruleId: REGISTRY_TOKEN_RULE_IDS.DOCKER_HUB_TOKEN,
    registryName: "Docker Hub",
    tokenLabel: "Docker Hub Personal Access Token",
    severity: "CRITICAL",
    universalPatterns: [
      /\b(dckr_pat_[A-Za-z0-9_-]{20,})\b/g,
      /\b(?:DOCKER_HUB_TOKEN|DOCKERHUB_TOKEN|DOCKER_HUB_PASSWORD|DOCKER_PASSWORD)["']?\s*[:=]\s*["']?([^\s"'\r\n]{12,})["']?/gi,
    ],
    configMatcher: (normPath, fileText) =>
      /(?:^|\/)\.docker\/config\.json$/i.test(normPath) && /docker\.io/i.test(fileText),
    configPatterns: [/["']auth["']\s*:\s*["']([A-Za-z0-9+/=]{16,})["']/gi],
  },
  {
    ruleId: REGISTRY_TOKEN_RULE_IDS.PACKAGIST_TOKEN,
    registryName: "Packagist",
    tokenLabel: "Packagist Publish / Composer Token",
    severity: "CRITICAL",
    universalPatterns: [
      /\b(packagist_[A-Za-z0-9_-]{16,})\b/gi,
      /\b(?:PACKAGIST_API_TOKEN|PACKAGIST_TOKEN|COMPOSER_PACKAGIST_TOKEN)["']?\s*[:=]\s*["']?([^\s"'\r\n]{12,})["']?/gi,
      /\bcomposer\s+config\b[^\r\n]*?(?:repo\.packagist\.com|packagist\.org)\s+["']?([^\s"'\r\n]{12,})["']?/gi,
    ],
    configMatcher: (_normPath, fileText) => /packagist\.(?:org|com)/i.test(fileText),
    configPatterns: [
      /["']?(?:password|bearer|token)["']?\s*[:=]\s*["']([A-Za-z0-9_.-]{12,})["']/gi,
    ],
  },
];

const PLACEHOLDER_VALUE_RE =
  /^(?:your[_-].*|placeholder.*|dummy.*|example.*|sample.*|changeme.*|replace[_-]me.*|test[_-]token.*|fake[_-].*|redacted|masked|none|null|undefined|pypi-(?:placeholder|example|your|dummy|test)[A-Za-z0-9_-]*|rubygems_(?:placeholder|example|your|dummy|test)[a-f0-9_]*|rubygems_(?:0{16,}|x{16,})|oy2(?:placeholder|example|0{16,}|x{16,})[a-z0-9]*|cio(?:placeholder|example|0{16,}|x{16,})[A-Za-z0-9]*|dckr_pat_(?:placeholder|example|your|dummy|test)[A-Za-z0-9_-]*|\$\{[^}]+\}|\$\([^)]+\)|%[A-Z0-9_]+%|\$[A-Z_][A-Z0-9_]*$|<[^>\r\n]+>|process\.env\.|os\.environ|os\.getenv)/i;

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

function extractLines(file: FileChange): AnalyzedLine[] {
  if (typeof file.content === "string" && file.content.trim()) {
    return file.content
      .replace(/\r\n/g, "\n")
      .split("\n")
      .map((content, idx) => ({ number: idx + 1, content, kind: "added" as const }));
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) return [];
  const isDiff = patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"));
  if (isDiff) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines.map((l) => ({
          number: l.number,
          content: l.content,
          kind: l.kind,
        }));
      }
    } catch {
      // Fall through
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((content, idx) => ({ number: idx + 1, content, kind: "added" as const }));
}

function isSkippableTokenValue(raw: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 6) return true;
  if (PLACEHOLDER_VALUE_RE.test(trimmed)) return true;
  if (/^(?:[xX*.-]{6,}|0{8,}|12345678\d*)$/.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

/**
 * Evaluates source files and registry configs (`.pypirc`, `.gem/credentials`,
 * `NuGet.config`, `.cargo/credentials`, `auth.json`, `.docker/config.json`)
 * for leaked package/container registry publish tokens (#2992).
 */
export function runRegistryTokenRules(
  fileChanges: readonly FileChange[],
  options: RegistryTokenRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "registryTokens",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    const normPath = file.filename.replace(/\\/g, "/");
    const lines = extractLines(file);
    if (lines.length === 0) continue;
    const fileText = lines.map((l) => l.content).join("\n");

    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;
      const trimmedLine = line.content.trim();
      if (trimmedLine.startsWith("#") || trimmedLine.startsWith("//")) continue;

      for (const spec of REGISTRY_SPECS) {
        if (filter.isRuleDisabled(spec.ruleId)) continue;

        const patternsToRun: RegExp[] = [...spec.universalPatterns];
        if (spec.configPatterns && spec.configMatcher && spec.configMatcher(normPath, fileText)) {
          patternsToRun.push(...spec.configPatterns);
        }

        for (const pattern of patternsToRun) {
          pattern.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = pattern.exec(line.content)) !== null) {
            if (m.index === pattern.lastIndex) pattern.lastIndex += 1;
            const rawSecret = m[1] ?? m[0]!;
            if (isSkippableTokenValue(rawSecret, customPlaceholders)) {
              if (!pattern.global) break;
              continue;
            }

            const dedupKey = `${file.filename}:${line.number}:${spec.ruleId}:${rawSecret}`;
            if (seenKeys.has(dedupKey)) {
              if (!pattern.global) break;
              continue;
            }
            seenKeys.add(dedupKey);

            const maskedVal = maskSecretValue(rawSecret);
            const maskedSnippet = maskFindingText(trimmedLine.split(rawSecret).join(maskedVal));

            const remediation = [
              `1. Revoke the leaked ${spec.registryName} credential immediately in your ${spec.registryName} account settings.`,
              `2. **Supply-chain risk:** Published package registry tokens allow unauthorized package uploads or overwrites under your project's namespace. Inject publish credentials only in protected CI/CD secrets rather than committing tokens or config files (\`.pypirc\`, \`.gem/credentials\`, \`NuGet.config\`).`,
              `3. Audit recent package releases for unexpected or malicious versions.`,
            ].join("\n");

            const description = `[${spec.ruleId}] [${SUPPLY_CHAIN_CATEGORY}] (${spec.registryName} / CWE-798) Exposed ${spec.tokenLabel} (\`${maskedVal}\`) in \`${file.filename}\` (line ${line.number}).\n\n${remediation}`;

            const standardFp = computeFingerprint(
              repositoryId,
              file.filename,
              "Secret",
              `${spec.ruleId}:${maskedVal}`,
            );
            const dynFp = computeDynamicFingerprint(
              repositoryId,
              file.filename,
              "Secret",
              `${spec.ruleId}:${maskedVal}`,
            );

            findings.push({
              type: "Secret",
              category: SUPPLY_CHAIN_CATEGORY,
              severity: spec.severity,
              confidence: "HIGH",
              confidenceReason: `Deterministic supply-chain ${spec.registryName} registry token rule: ${spec.ruleId}`,
              fileLocation: file.filename,
              lineStart: line.number,
              lineEnd: line.number,
              codeSnippet: maskedSnippet,
              description,
              remediation,
              guidance: remediation,
              cwe: "CWE-798",
              matchedSignatures: [spec.ruleId],
              fingerprint: standardFp,
              dynamicFingerprint: dynFp.fingerprint,
            });
            if (!pattern.global) break;
          }
        }
      }
    }
  }

  return findings;
}
