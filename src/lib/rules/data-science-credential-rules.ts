/**
 * Deterministic Data Science, Experiment Tracking & R Environment Credential Rules (#3074)
 *
 * Detects hardcoded credentials across data science artifacts and scripts:
 *  1. Kaggle (`kaggle.json` `{ "username", "key" }` & `KAGGLE_KEY`) (`SEC_DS_KAGGLE_CREDENTIALS`)
 *  2. Weights & Biases (`wandb_v1_...`, `WANDB_API_KEY`, `wandb.login(key=...)`) (`SEC_DS_WANDB_KEY`)
 *  3. Comet ML (`COMET_API_KEY`, `comet_ml.API(api_key=...)`) (`SEC_DS_COMET_KEY`)
 *  4. MLflow (`MLFLOW_TRACKING_TOKEN`, `MLFLOW_TRACKING_PASSWORD`, tracking URI credentials) (`SEC_DS_MLFLOW_CREDENTIALS`)
 *  5. R Environment files (`.Renviron` / `.Renviron.*` non-empty secrets & tokens) (`SEC_DS_RENVIRON_SECRET`)
 *
 * Design guarantees:
 *  - Uses explicit key-name / platform context for ambiguous token formats (e.g. hex keys).
 *  - Empty `.Renviron` variables (`VAR=`, `VAR=""`, comments) and placeholders are never flagged.
 *  - Every finding identifies the platform, masks the secret value, and includes a rotation URL.
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import {
  detectSecretsInAddedLines,
  isPlaceholder,
  maskSecretValue,
} from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";
import { isRemovedFileChange, type RuleFileChange } from "./rule-contracts";

export const DATA_SCIENCE_RULE_IDS = {
  KAGGLE_CREDENTIALS: "SEC_DS_KAGGLE_CREDENTIALS",
  WANDB_KEY: "SEC_DS_WANDB_KEY",
  COMET_KEY: "SEC_DS_COMET_KEY",
  MLFLOW_CREDENTIALS: "SEC_DS_MLFLOW_CREDENTIALS",
  RENVIRON_SECRET: "SEC_DS_RENVIRON_SECRET",
} as const;

export type DataScienceRuleId = (typeof DATA_SCIENCE_RULE_IDS)[keyof typeof DATA_SCIENCE_RULE_IDS];

export interface DataScienceRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

export const DATA_SCIENCE_ROTATION_URLS: Record<DataScienceRuleId, string> = {
  [DATA_SCIENCE_RULE_IDS.KAGGLE_CREDENTIALS]: "https://www.kaggle.com/settings/account",
  [DATA_SCIENCE_RULE_IDS.WANDB_KEY]: "https://wandb.ai/authorize",
  [DATA_SCIENCE_RULE_IDS.COMET_KEY]: "https://www.comet.com/account-settings/apiKeys",
  [DATA_SCIENCE_RULE_IDS.MLFLOW_CREDENTIALS]: "https://mlflow.org/docs/latest/auth/",
  [DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET]:
    "https://docs.posit.co/ide/user/ide/guide/environments/r/renviron.html",
};

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

interface ProviderRuleMeta {
  ruleId: DataScienceRuleId;
  platform: string;
  tokenLabel: string;
  severity: Severity;
  rotationUrl: string;
  remediationNote: string;
}

const PROVIDER_META: Record<DataScienceRuleId, ProviderRuleMeta> = {
  [DATA_SCIENCE_RULE_IDS.KAGGLE_CREDENTIALS]: {
    ruleId: DATA_SCIENCE_RULE_IDS.KAGGLE_CREDENTIALS,
    platform: "Kaggle",
    tokenLabel: "Kaggle API Key",
    severity: "HIGH",
    rotationUrl: DATA_SCIENCE_ROTATION_URLS[DATA_SCIENCE_RULE_IDS.KAGGLE_CREDENTIALS],
    remediationNote:
      "Expire the exposed API token in Kaggle Account Settings, remove `kaggle.json` from Git (`git rm --cached kaggle.json`), and add `kaggle.json` to `.gitignore`.",
  },
  [DATA_SCIENCE_RULE_IDS.WANDB_KEY]: {
    ruleId: DATA_SCIENCE_RULE_IDS.WANDB_KEY,
    platform: "Weights & Biases (W&B)",
    tokenLabel: "Weights & Biases API Key",
    severity: "CRITICAL",
    rotationUrl: DATA_SCIENCE_ROTATION_URLS[DATA_SCIENCE_RULE_IDS.WANDB_KEY],
    remediationNote:
      "Revoke and regenerate the W&B API key from your Authorize page, and inject `WANDB_API_KEY` via runtime environment secrets instead.",
  },
  [DATA_SCIENCE_RULE_IDS.COMET_KEY]: {
    ruleId: DATA_SCIENCE_RULE_IDS.COMET_KEY,
    platform: "Comet ML",
    tokenLabel: "Comet ML API Key",
    severity: "HIGH",
    rotationUrl: DATA_SCIENCE_ROTATION_URLS[DATA_SCIENCE_RULE_IDS.COMET_KEY],
    remediationNote:
      "Revoke the leaked Comet API key in Comet Account Settings and pass `COMET_API_KEY` via environment variables or `~/.comet.config` outside Git.",
  },
  [DATA_SCIENCE_RULE_IDS.MLFLOW_CREDENTIALS]: {
    ruleId: DATA_SCIENCE_RULE_IDS.MLFLOW_CREDENTIALS,
    platform: "MLflow",
    tokenLabel: "MLflow Tracking Credential",
    severity: "HIGH",
    rotationUrl: DATA_SCIENCE_ROTATION_URLS[DATA_SCIENCE_RULE_IDS.MLFLOW_CREDENTIALS],
    remediationNote:
      "Rotate the MLflow tracking token or user password immediately and configure `MLFLOW_TRACKING_TOKEN` / `MLFLOW_TRACKING_PASSWORD` via your secrets manager.",
  },
  [DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET]: {
    ruleId: DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET,
    platform: "R Environment (.Renviron)",
    tokenLabel: "R Environment Secret",
    severity: "HIGH",
    rotationUrl: DATA_SCIENCE_ROTATION_URLS[DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET],
    remediationNote:
      "Rotate exposed credentials, keep `.Renviron` untracked in `.gitignore`, and leave template files containing only empty keys (e.g. `API_KEY=`).",
  },
};

const MAX_SCAN_LINES = 4000;
const MAX_LINE_CHARS = 8192;

const NON_LITERAL_REF_RE =
  /^(?:process\.env|os\.environ|os\.getenv|Sys\.getenv|Sys\.setenv|getenv|vault\.|secrets\.|\$\{?|<[^>]+>|\{\{[^}]+\}\}|\[?(?:REDACTED|MASKED|OMITTED|HIDDEN|SECRET)\]?)/i;

const KNOWN_PLACEHOLDER_VALUE_RE =
  /^(?:your[_-]?(?:api[_-]?)?(?:key|token|secret|password)|example|sample|dummy|mock|placeholder|changeme|change[_-]me|replace[_-]me|xxx+|\*{3,})$/i;

// Kaggle: `kaggle.json` keys or `KAGGLE_KEY` env/assignment
const KAGGLE_JSON_KEY_RE = /["']key["'][ \t]*:[ \t]*["']([A-Za-z0-9_-]{16,128})["']/g;
const KAGGLE_ENV_KEY_RE =
  /\b(?:KAGGLE_KEY|kaggle_key|kaggle_api_key)["']?[ \t]*[:=][ \t]*(?:(["'])([A-Za-z0-9_-]{16,128})\1|([A-Za-z0-9_-]{16,128}))/gi;

// Weights & Biases: explicit `wandb_v1_...` or contextual `WANDB_API_KEY` / `wandb.login(key=...)`
const WANDB_PREFIX_RE = /\b(wandb_v1_[A-Za-z0-9_-]{24,128})\b/g;
const WANDB_CONTEXT_RE =
  /\b(?:WANDB_API_KEY|wandb_api_key|wandbApiKey)["']?[ \t]*[:=][ \t]*(?:(["'])([A-Za-z0-9_-]{24,128})\1|([a-f0-9]{40}))/gi;
const WANDB_LOGIN_CALL_RE =
  /\bwandb\.login\([ \t]*(?:key[ \t]*=[ \t]*)?(["'])([A-Za-z0-9_-]{24,128})\1/gi;

// Comet ML: `COMET_API_KEY`, `.comet.config` `api_key`, `comet_ml.API(api_key=...)` / `Experiment(api_key=...)`
const COMET_KEY_RE =
  /\b(?:COMET_API_KEY|comet_api_key|cometApiKey)["']?[ \t]*[:=][ \t]*(?:(["'])([A-Za-z0-9_-]{16,128})\1|([A-Za-z0-9_-]{20,128}))/gi;
const COMET_SDK_RE =
  /\b(?:comet_ml\.)?(?:API|Experiment|ExistingExperiment|OfflineExperiment)\([ \t]*api_key[ \t]*=[ \t]*(["'])([A-Za-z0-9_-]{16,128})\1/gi;
const COMET_INI_API_KEY_RE =
  /^[ \t]*api_key[ \t]*=[ \t]*(?:(["'])([A-Za-z0-9_-]{16,128})\1|([A-Za-z0-9_-]{20,128}))$/i;

// MLflow: tracking token, tracking password, or tracking URI with embedded password
const MLFLOW_CRED_RE =
  /\b(?:MLFLOW_TRACKING_TOKEN|MLFLOW_TRACKING_PASSWORD|mlflow_tracking_token|mlflow_tracking_password)["']?[ \t]*[:=][ \t]*(?:(["'])([^"'\r\n]{6,256})\1|([^\s"'#;\r\n]{6,256}))/gi;
const MLFLOW_URI_CREDS_RE =
  /\bhttps?:\/\/[^:/\s"'`<>]{1,128}:([^@\s"'`<>]{6,256})@[A-Za-z0-9._-]+(?::\d{1,5})?[^\s"'`<>]*/gi;

// `.Renviron` key=value lines
const RENVIRON_ASSIGN_RE =
  /^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]{1,128})[ \t]*=[ \t]*(.*)$/;
const RENVIRON_SECRET_NAME_RE =
  /(?:API_KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|PAT|ACCESS_KEY|PRIVATE_KEY|CLIENT_SECRET|CREDENTIAL|AUTH|DSN|CONNECTION_STRING|DATABASE_URL|SIGNING_KEY)$/i;

export function isKaggleJsonFile(filename: string): boolean {
  if (!filename || typeof filename !== "string") return false;
  const base = path.posix.basename(filename.trim().replace(/\\/g, "/")).toLowerCase();
  return base === "kaggle.json";
}

export function isRenvironFile(filename: string): boolean {
  if (!filename || typeof filename !== "string") return false;
  const base = path.posix.basename(filename.trim().replace(/\\/g, "/")).toLowerCase();
  return base === ".renviron" || base.startsWith(".renviron.");
}

function isCometConfigFile(filename: string): boolean {
  if (!filename || typeof filename !== "string") return false;
  const base = path.posix.basename(filename.trim().replace(/\\/g, "/")).toLowerCase();
  return base === ".comet.config" || base === "comet.config";
}

function extractLines(file: FileChange): AnalyzedLine[] {
  if (typeof file.content === "string" && file.content.length > 0) {
    return file.content
      .replace(/\r\n/g, "\n")
      .split("\n")
      .slice(0, MAX_SCAN_LINES)
      .map((content, idx) => ({
        number: idx + 1,
        content: content.length > MAX_LINE_CHARS ? content.slice(0, MAX_LINE_CHARS) : content,
        kind: "added" as const,
      }));
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) return [];
  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines.slice(0, MAX_SCAN_LINES).map((line) => ({
          number: line.number,
          content:
            line.content.length > MAX_LINE_CHARS
              ? line.content.slice(0, MAX_LINE_CHARS)
              : line.content,
          kind: line.kind,
        }));
      }
    } catch {
      // Fallback below
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .slice(0, MAX_SCAN_LINES)
    .map((content, idx) => ({
      number: idx + 1,
      content: content.length > MAX_LINE_CHARS ? content.slice(0, MAX_LINE_CHARS) : content,
      kind: "added" as const,
    }));
}

function stripOuterQuotesAndComment(rawVal: string): string {
  const trimmed = rawVal.trim();
  if (!trimmed) return "";

  if (trimmed.startsWith('"')) {
    const endQuote = trimmed.indexOf('"', 1);
    return endQuote > 0 ? trimmed.slice(1, endQuote).trim() : trimmed.slice(1).trim();
  }
  if (trimmed.startsWith("'")) {
    const endQuote = trimmed.indexOf("'", 1);
    return endQuote > 0 ? trimmed.slice(1, endQuote).trim() : trimmed.slice(1).trim();
  }

  const commentIdx = trimmed.search(/[ \t]+#/);
  const unquoted = commentIdx >= 0 ? trimmed.slice(0, commentIdx) : trimmed;
  return unquoted.trim();
}

function isIgnorableValue(
  rawValue: string,
  customPlaceholders: readonly string[],
  minLength = 6,
): boolean {
  const trimmed = rawValue.trim();
  if (!trimmed || trimmed.length < minLength) return true;
  if (NON_LITERAL_REF_RE.test(trimmed)) return true;
  if (KNOWN_PLACEHOLDER_VALUE_RE.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  if (trimmed.includes("$") || trimmed.includes("`")) return true;
  return false;
}

/**
 * Inspects changed files for committed Kaggle credentials, W&B / Comet / MLflow
 * experiment tracking keys, and populated `.Renviron` secrets (#3074).
 */
export function runDataScienceCredentialRules(
  fileChanges: readonly RuleFileChange[],
  options: DataScienceRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "dataScience",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    if (isRemovedFileChange(file)) continue;
    const lines = extractLines(file);
    if (lines.length === 0) continue;

    const fullText = lines.map((l) => l.content).join("\n");
    const kaggleJsonFile = isKaggleJsonFile(file.filename);
    const renvironFile = isRenvironFile(file.filename);
    const cometConfigFile =
      isCometConfigFile(file.filename) ||
      /\[comet(?:\s+[^\]]*)?\]/i.test(fullText) ||
      /\bcomet_ml\b/i.test(fullText);
    const mlflowContext =
      /\b(?:mlflow|MLFLOW_TRACKING_URI)\b/i.test(fullText) || /mlflow/i.test(file.filename);
    const kaggleHasUsername = kaggleJsonFile || /["']username["'][ \t]*:/i.test(fullText);

    const recordFinding = (
      ruleId: DataScienceRuleId,
      lineNumber: number,
      lineContent: string,
      rawSecret: string,
      extraPlatformLabel?: string,
      minLen = 6,
    ) => {
      if (filter.isRuleDisabled(ruleId)) return;
      if (isIgnorableValue(rawSecret, customPlaceholders, minLen)) return;

      const dedupKey = `${file.filename}:${lineNumber}:${ruleId}:${rawSecret}`;
      if (seenKeys.has(dedupKey)) return;
      seenKeys.add(dedupKey);

      const meta = PROVIDER_META[ruleId];
      const platformDisplay = extraPlatformLabel
        ? `${meta.platform} (${extraPlatformLabel})`
        : meta.platform;
      const maskedVal = maskSecretValue(rawSecret);
      const maskedSnippet = maskFindingText(lineContent.trim().split(rawSecret).join(maskedVal));
      const remediation = [
        `1. Rotate this ${meta.platform} credential immediately at: ${meta.rotationUrl}`,
        `2. ${meta.remediationNote}`,
      ].join("\n");

      const description = `[${ruleId}] (${platformDisplay} / CWE-798) Hardcoded ${meta.tokenLabel} (\`${maskedVal}\`) detected in \`${file.filename}\` at line ${lineNumber}.\n\n${remediation}`;

      const standardFp = computeFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${ruleId}:${maskedVal}`,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${ruleId}:${maskedVal}`,
      );

      findings.push({
        type: "Secret",
        severity: meta.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic ${meta.platform} credential rule: ${ruleId}`,
        fileLocation: file.filename,
        lineStart: lineNumber,
        lineEnd: lineNumber,
        codeSnippet: maskedSnippet,
        description,
        remediation,
        guidance: remediation,
        cwe: "CWE-798",
        matchedSignatures: [ruleId],
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      });
    };

    for (const line of lines) {
      if (line.kind !== "added") continue;
      const trimmed = line.content.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;

      // 1. Kaggle credentials (`kaggle.json` or `KAGGLE_KEY`)
      if (kaggleHasUsername) {
        KAGGLE_JSON_KEY_RE.lastIndex = 0;
        let km: RegExpExecArray | null;
        while ((km = KAGGLE_JSON_KEY_RE.exec(line.content)) !== null) {
          if (km[1]) {
            recordFinding(
              DATA_SCIENCE_RULE_IDS.KAGGLE_CREDENTIALS,
              line.number,
              line.content,
              km[1],
              undefined,
              16,
            );
          }
        }
      }
      KAGGLE_ENV_KEY_RE.lastIndex = 0;
      let kem: RegExpExecArray | null;
      while ((kem = KAGGLE_ENV_KEY_RE.exec(line.content)) !== null) {
        const val = kem[2] ?? kem[3];
        if (val) {
          recordFinding(
            DATA_SCIENCE_RULE_IDS.KAGGLE_CREDENTIALS,
            line.number,
            line.content,
            val,
            undefined,
            16,
          );
        }
      }

      // 2. Weights & Biases (`wandb_v1_...`, `WANDB_API_KEY`, `wandb.login`)
      for (const pattern of [WANDB_PREFIX_RE, WANDB_CONTEXT_RE, WANDB_LOGIN_CALL_RE]) {
        pattern.lastIndex = 0;
        let wm: RegExpExecArray | null;
        while ((wm = pattern.exec(line.content)) !== null) {
          const val = wm[2] ?? wm[3] ?? wm[1];
          if (val) {
            recordFinding(
              DATA_SCIENCE_RULE_IDS.WANDB_KEY,
              line.number,
              line.content,
              val,
              undefined,
              24,
            );
          }
        }
      }

      // 3. Comet ML (`COMET_API_KEY`, `comet_ml.*(api_key=...)`, `.comet.config` `api_key=...`)
      for (const pattern of [COMET_KEY_RE, COMET_SDK_RE]) {
        pattern.lastIndex = 0;
        let cm: RegExpExecArray | null;
        while ((cm = pattern.exec(line.content)) !== null) {
          const val = cm[2] ?? cm[3] ?? cm[1];
          if (val) {
            recordFinding(
              DATA_SCIENCE_RULE_IDS.COMET_KEY,
              line.number,
              line.content,
              val,
              undefined,
              16,
            );
          }
        }
      }
      if (cometConfigFile) {
        const iniMatch = COMET_INI_API_KEY_RE.exec(line.content);
        const iniVal = iniMatch?.[2] ?? iniMatch?.[3];
        if (iniVal) {
          recordFinding(
            DATA_SCIENCE_RULE_IDS.COMET_KEY,
            line.number,
            line.content,
            iniVal,
            undefined,
            16,
          );
        }
      }

      // 4. MLflow tracking credentials
      MLFLOW_CRED_RE.lastIndex = 0;
      let mm: RegExpExecArray | null;
      while ((mm = MLFLOW_CRED_RE.exec(line.content)) !== null) {
        const val = mm[2] ?? mm[3];
        if (val) {
          recordFinding(
            DATA_SCIENCE_RULE_IDS.MLFLOW_CREDENTIALS,
            line.number,
            line.content,
            val,
            undefined,
            6,
          );
        }
      }
      if (mlflowContext) {
        MLFLOW_URI_CREDS_RE.lastIndex = 0;
        let um: RegExpExecArray | null;
        while ((um = MLFLOW_URI_CREDS_RE.exec(line.content)) !== null) {
          if (um[1]) {
            recordFinding(
              DATA_SCIENCE_RULE_IDS.MLFLOW_CREDENTIALS,
              line.number,
              line.content,
              um[1],
              undefined,
              6,
            );
          }
        }
      }

      // 5. `.Renviron` non-empty entries (empty values & placeholders are never flagged)
      if (renvironFile) {
        const rMatch = RENVIRON_ASSIGN_RE.exec(line.content);
        if (rMatch) {
          const varName = rMatch[1]!;
          const rawValue = stripOuterQuotesAndComment(rMatch[2] ?? "");
          if (!rawValue) continue;

          // Flag if value matches an existing known token format OR if key name indicates a secret
          const sharedHits = detectSecretsInAddedLines(
            file.filename,
            [{ number: line.number, content: line.content }],
            [...customPlaceholders],
            repositoryId,
          );
          if (sharedHits.length > 0) {
            for (const hit of sharedHits) {
              const snippetMasked = maskFindingText(hit.codeSnippet || line.content);
              const meta = PROVIDER_META[DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET];
              const dedupKey = `${file.filename}:${line.number}:${DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET}:${varName}`;
              if (
                !filter.isRuleDisabled(DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET) &&
                !seenKeys.has(dedupKey)
              ) {
                seenKeys.add(dedupKey);
                const remediation = [
                  `1. Rotate the credential in \`${varName}\` using the provider portal or R guide: ${meta.rotationUrl}`,
                  `2. ${meta.remediationNote}`,
                ].join("\n");
                findings.push({
                  ...hit,
                  type: "Secret",
                  severity: hit.severity ?? "HIGH",
                  confidence: "HIGH",
                  confidenceReason: `Deterministic .Renviron secret rule: ${DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET}`,
                  fileLocation: file.filename,
                  lineStart: line.number,
                  lineEnd: line.number,
                  codeSnippet: snippetMasked,
                  description: `[${DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET}] (${meta.platform} / CWE-798) Exposed credential in \`${varName}\` inside \`${file.filename}\` at line ${line.number}.\n\n${remediation}`,
                  remediation,
                  guidance: remediation,
                  cwe: "CWE-798",
                  matchedSignatures: Array.from(
                    new Set([
                      DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET,
                      ...(hit.matchedSignatures ?? []),
                    ]),
                  ),
                });
              }
            }
          } else if (RENVIRON_SECRET_NAME_RE.test(varName)) {
            recordFinding(
              DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET,
              line.number,
              line.content,
              rawValue,
              varName,
              8,
            );
          }
        }
      }
    }
  }

  return findings;
}
