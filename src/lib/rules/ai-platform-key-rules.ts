/**
 * Deterministic AI Platform API Key & Token Rules (#2993)
 *
 * Detects hardcoded credentials across 6 AI / ML platforms frequently pasted into
 * notebooks, scripts, and prototypes:
 *  1. Hugging Face User Access Tokens (`hf_...`) (`SEC_AI_HUGGINGFACE_TOKEN`)
 *  2. Cohere API Keys (`COHERE_API_KEY`, `CO_API_KEY`, `cohere.Client(...)`) (`SEC_AI_COHERE_KEY`)
 *  3. Replicate API Tokens (`r8_...` or `REPLICATE_API_TOKEN=...`) (`SEC_AI_REPLICATE_TOKEN`)
 *  4. Mistral AI API Keys (`MISTRAL_API_KEY`, `Mistral(api_key=...)`) (`SEC_AI_MISTRAL_KEY`)
 *  5. Perplexity API Keys (`pplx-...` or `PERPLEXITY_API_KEY=...`) (`SEC_AI_PERPLEXITY_KEY`)
 *  6. ElevenLabs API Keys (`ELEVENLABS_API_KEY`, `xi-api-key`, `ElevenLabs(api_key=...)`, or `sk_[0-9a-f]{40,}` with ElevenLabs context) (`SEC_AI_ELEVENLABS_KEY`)
 *
 * Design guarantees:
 *  - Environment variable references (`process.env.X`, `os.environ["X"]`, `os.getenv("X")`,
 *    `${X}`, blank `X=`, or bare identifier mentions) are NEVER flagged.
 *  - Placeholders (`your_api_key`, `changeme`, etc.) are NEVER flagged.
 *  - Every finding explicitly identifies the AI platform, warns of unauthorized spend /
 *    runaway billing risk in remediation, and masks the leaked value in all output fields.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const AI_PLATFORM_KEY_RULE_IDS = {
  HUGGINGFACE_TOKEN: "SEC_AI_HUGGINGFACE_TOKEN",
  COHERE_KEY: "SEC_AI_COHERE_KEY",
  REPLICATE_TOKEN: "SEC_AI_REPLICATE_TOKEN",
  MISTRAL_KEY: "SEC_AI_MISTRAL_KEY",
  PERPLEXITY_KEY: "SEC_AI_PERPLEXITY_KEY",
  ELEVENLABS_KEY: "SEC_AI_ELEVENLABS_KEY",
} as const;

export type AiPlatformKeyRuleId =
  (typeof AI_PLATFORM_KEY_RULE_IDS)[keyof typeof AI_PLATFORM_KEY_RULE_IDS];

export interface AiPlatformKeyRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface AiProviderSpec {
  ruleId: AiPlatformKeyRuleId;
  platform: string;
  tokenLabel: string;
  severity: Severity;
  /** Regex capturing the token value in capture group 1. */
  patterns: readonly RegExp[];
  /** Optional file/line context predicate required when using a non-unique prefix. */
  requiresLineOrFileContext?: (line: string, fileText: string) => boolean;
}

const AI_PROVIDER_SPECS: readonly AiProviderSpec[] = [
  {
    ruleId: AI_PLATFORM_KEY_RULE_IDS.HUGGINGFACE_TOKEN,
    platform: "Hugging Face",
    tokenLabel: "Hugging Face User Access Token",
    severity: "CRITICAL",
    patterns: [
      /\b(hf_[A-Za-z0-9]{24,})\b/g,
      /\b(?:HF_TOKEN|HUGGING_?FACE_(?:HUB_)?TOKEN|HUGGINGFACEHUB_API_TOKEN)["']?\s*[:=]\s*["']([A-Za-z0-9_-]{20,})["']/gi,
    ],
  },
  {
    ruleId: AI_PLATFORM_KEY_RULE_IDS.COHERE_KEY,
    platform: "Cohere",
    tokenLabel: "Cohere API Key",
    severity: "CRITICAL",
    patterns: [
      /\b(?:COHERE_API_KEY|CO_API_KEY|cohere_api_key|cohereApiKey)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{20,})["']?/gi,
      /\bcohere\s*\.\s*(?:Client|ClientV2|AsyncClient|AsyncClientV2)\s*\(\s*(?:api_key\s*=\s*)?["']([A-Za-z0-9_-]{20,})["']/gi,
      /\bnew\s+CohereClient\s*\(\s*\{\s*token\s*:\s*["']([A-Za-z0-9_-]{20,})["']/gi,
    ],
  },
  {
    ruleId: AI_PLATFORM_KEY_RULE_IDS.REPLICATE_TOKEN,
    platform: "Replicate",
    tokenLabel: "Replicate API Token",
    severity: "CRITICAL",
    patterns: [
      /\b(r8_[A-Za-z0-9]{20,})\b/g,
      /\b(?:REPLICATE_API_TOKEN|REPLICATE_API_KEY|replicate_api_token)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{20,})["']?/gi,
      /\breplicate\s*\.\s*Client\s*\(\s*api_token\s*=\s*["']([A-Za-z0-9_-]{20,})["']/gi,
    ],
  },
  {
    ruleId: AI_PLATFORM_KEY_RULE_IDS.MISTRAL_KEY,
    platform: "Mistral",
    tokenLabel: "Mistral API Key",
    severity: "CRITICAL",
    patterns: [
      /\b(?:MISTRAL_API_KEY|mistral_api_key|mistralApiKey)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{20,})["']?/gi,
      /\bnew\s+Mistral(?:Client)?\s*\(\s*(?:\{\s*apiKey\s*:\s*)?["']([A-Za-z0-9_-]{20,})["']/gi,
      /\bMistral(?:Client)?\s*\(\s*api_key\s*=\s*["']([A-Za-z0-9_-]{20,})["']/gi,
    ],
  },
  {
    ruleId: AI_PLATFORM_KEY_RULE_IDS.PERPLEXITY_KEY,
    platform: "Perplexity",
    tokenLabel: "Perplexity API Key",
    severity: "CRITICAL",
    patterns: [
      /\b(pplx-[A-Za-z0-9]{20,})\b/g,
      /\b(?:PERPLEXITY_API_KEY|PPLX_API_KEY|perplexity_api_key)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{20,})["']?/gi,
    ],
  },
  {
    ruleId: AI_PLATFORM_KEY_RULE_IDS.ELEVENLABS_KEY,
    platform: "ElevenLabs",
    tokenLabel: "ElevenLabs API Key",
    severity: "CRITICAL",
    patterns: [
      /\b(?:ELEVENLABS_API_KEY|ELEVEN_API_KEY|elevenlabs_api_key|elevenApiKey|xi-api-key)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{20,})["']?/gi,
      /\b(?:new\s+)?ElevenLabs(?:Client)?\s*\(\s*(?:\{\s*apiKey\s*:\s*|api_key\s*=\s*)?["']([A-Za-z0-9_-]{20,})["']/gi,
      /\b(sk_[a-f0-9]{40,})\b/g,
    ],
    requiresLineOrFileContext: (line: string, fileText: string) =>
      /(?:elevenlabs|eleven_api|xi-api-key)/i.test(line) ||
      /(?:elevenlabs|ELEVENLABS_API_KEY|xi-api-key)/i.test(fileText),
  },
];

const NON_LITERAL_ENV_VALUE_RE =
  /^(?:process\.env\b|os\.(?:environ|getenv)\b|import\.meta\.env\b|Deno\.env\b|getenv\s*\(|\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*$|<[^>]+>|YOUR[_-].*|PLACEHOLDER.*|DUMMY.*|EXAMPLE.*|SAMPLE.*|CHANGEME.*|REDACTED|MASKED)/i;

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

function isIgnorableAiTokenValue(val: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = val.trim();
  if (!trimmed || trimmed.length < 16) return true;
  if (NON_LITERAL_ENV_VALUE_RE.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

/**
 * Scans changed files (including notebooks and scripts) for hardcoded AI platform
 * API keys and access tokens across Hugging Face, Cohere, Replicate, Mistral,
 * Perplexity, and ElevenLabs (#2993).
 */
export function runAiPlatformKeyRules(
  fileChanges: readonly FileChange[],
  options: AiPlatformKeyRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "aiPlatformKeys",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    const lines = extractLines(file);
    if (lines.length === 0) continue;
    const fileText = lines.map((l) => l.content).join("\n");

    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;

      for (const spec of AI_PROVIDER_SPECS) {
        if (filter.isRuleDisabled(spec.ruleId)) continue;

        for (let pIdx = 0; pIdx < spec.patterns.length; pIdx++) {
          const pattern = spec.patterns[pIdx]!;
          // Contextual `sk_...` pattern for ElevenLabs (last pattern) requires context on line/file
          if (
            spec.ruleId === AI_PLATFORM_KEY_RULE_IDS.ELEVENLABS_KEY &&
            pIdx === spec.patterns.length - 1 &&
            spec.requiresLineOrFileContext &&
            !spec.requiresLineOrFileContext(line.content, fileText)
          ) {
            continue;
          }

          pattern.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = pattern.exec(line.content)) !== null) {
            const rawSecret = m[1] ?? m[0]!;
            if (isIgnorableAiTokenValue(rawSecret, customPlaceholders)) continue;

            const dedupKey = `${file.filename}:${line.number}:${spec.ruleId}:${rawSecret}`;
            if (seenKeys.has(dedupKey)) continue;
            seenKeys.add(dedupKey);

            const maskedVal = maskSecretValue(rawSecret);
            const maskedLine = maskFindingText(
              line.content.trim().split(rawSecret).join(maskedVal),
            );

            const remediation = [
              `1. Revoke and rotate this ${spec.platform} credential in the ${spec.platform} dashboard immediately.`,
              `2. **Spend risk:** Leaked ${spec.platform} keys can be abused by unauthorized actors to run high-cost inference, GPU training, audio synthesis, or model hosting workloads on your account, resulting in unexpected large bills.`,
              `3. Load the key at runtime from environment variables (for example \`process.env\` / \`os.environ\`) or a secrets manager instead of committing literals in notebooks or scripts.`,
            ].join("\n");

            const description = `[${spec.ruleId}] (${spec.platform} / CWE-798) Hardcoded ${spec.tokenLabel} (\`${maskedVal}\`) detected in \`${file.filename}\` (line ${line.number}).\n\n${remediation}`;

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
              severity: spec.severity,
              confidence: "HIGH",
              confidenceReason: `Deterministic ${spec.platform} key rule: ${spec.ruleId}`,
              fileLocation: file.filename,
              lineStart: line.number,
              lineEnd: line.number,
              codeSnippet: maskedLine,
              description,
              remediation,
              guidance: remediation,
              cwe: "CWE-798",
              matchedSignatures: [spec.ruleId],
              fingerprint: standardFp,
              dynamicFingerprint: dynFp.fingerprint,
            });
          }
        }
      }
    }
  }

  return findings;
}
