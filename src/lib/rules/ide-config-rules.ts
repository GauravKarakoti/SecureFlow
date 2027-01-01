/**
 * Deterministic IDE Launch & Workspace Config Secret Scanner (#2997)
 *
 * Parses:
 *  - `.vscode/launch.json` (JSON with comments / JSONC supported)
 *  - `.vscode/settings.json` (JSON with comments / JSONC supported)
 *  - `.idea/runConfigurations/*.xml` and `.idea/workspace.xml` RunManager XML
 *
 * Inspects `env` blocks, `envFile` entries (flagging only credential patterns,
 * never plain file path references like `${workspaceFolder}/.env`), and
 * launch/VM arguments (`args`, `runtimeArgs`, `vmArgs`, `PROGRAM_PARAMETERS`,
 * `VM_PARAMETERS`), reporting the configuration name while masking secret literals
 * and safely skipping malformed files without crashing the scan.
 */

import { stripJsonComments } from "secureflow-cli/contracts";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue, SECRET_FAMILIES } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const IDE_CONFIG_RULE_IDS = {
  IDE_CONFIG_SECRET: "SEC_IDE_CONFIG_SECRET",
} as const;

export type IdeConfigRuleId = (typeof IDE_CONFIG_RULE_IDS)[keyof typeof IDE_CONFIG_RULE_IDS];

export type IdeConfigKind = "vscode-launch" | "vscode-settings" | "idea-run-config";

export interface IdeConfigRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

export interface IdeConfigScanResult {
  findings: ScanFinding[];
  malformedFiles: string[];
}

interface IdeCandidateFinding {
  configName: string;
  locationKind: "env" | "envFile" | "args";
  keyName: string;
  maskedValue: string;
  rawSecret: string;
  lineNumber: number;
  severity: Severity;
  reason: string;
}

const SENSITIVE_KEY_NAME_RE =
  /(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API[_.-]?KEY|APIKEY|AUTH|BEARER|PRIVATE[_.-]?KEY|ACCESS[_.-]?KEY|CLIENT[_.-]?SECRET|JWT|SIGNING[_.-]?KEY|CREDENTIAL|MASTER[_.-]?KEY|ENCRYPTION[_.-]?KEY|WEBHOOK[_.-]?SECRET|DATABASE[_.-]?PASSWORD)/i;

const NON_SECRET_VAR_RE =
  /^(?:NODE_ENV|ENVIRONMENT|ENV|PORT|HOST|HOSTNAME|LOG_LEVEL|DEBUG|TZ|LANG|PATH|PYTHONPATH|GOPATH|JAVA_HOME|CI)$/i;

const TEMPLATE_OR_ENV_REF_RE =
  /^\$\{[^}]+\}$|^\$ENV\{[^}]+\}$|^\$[A-Z_][A-Z0-9_]*$|^\$[A-Za-z0-9_.-]+\$$|<[^>\r\n]+>/;

const ENV_VAR_PREFIX_RE = /^(?:\$\{[^}]+\}|\$PROJECT_DIR\$)/;
const ENV_DIR_SEGMENT_RE = /^(?:\.{0,2}\/|\/|[A-Za-z0-9_.-]+\/)/;
const ENV_BASENAME_RE = /^[A-Za-z0-9_.*-]*\.env(?:\.[A-Za-z0-9_-]+)?$/i;
const ENV_SUFFIX_RE = /\.env(?:\.[A-Za-z0-9_-]+)?$/i;

function isEnvFilePathLike(value: string): boolean {
  if (!ENV_SUFFIX_RE.test(value)) {
    return false;
  }
  let rest = value;
  while (rest.length > 0) {
    if (!rest.includes("/") && ENV_BASENAME_RE.test(rest)) {
      return true;
    }
    const prefixMatch = ENV_VAR_PREFIX_RE.exec(rest) ?? ENV_DIR_SEGMENT_RE.exec(rest);
    if (!prefixMatch || prefixMatch[0].length === 0) {
      return false;
    }
    rest = rest.slice(prefixMatch[0].length);
  }
  return false;
}

const EXTRA_TOKEN_PATTERNS: readonly { name: string; re: RegExp }[] = [
  { name: "Stripe Key", re: /\b(?:sk|rk)_(?:test|live)_[A-Za-z0-9]{12,}\b/ },
  { name: "GitHub Token", re: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/ },
  { name: "AWS Access Key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: "OpenAI / Anthropic Key", re: /\bsk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{20,}\b/ },
  { name: "GitLab Token", re: /\bglpat-[A-Za-z0-9_-]{16,}\b/ },
  { name: "npm Token", re: /\bnpm_[A-Za-z0-9]{16,}\b/ },
  { name: "JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { name: "Bearer Token", re: /\bBearer\s+([A-Za-z0-9\-._~+/]{10,}=*)/i },
  { name: "PEM Private Key", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/ },
  {
    name: "Credential URI",
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|https?):\/\/[^:\s]+:[^@\s]+@[^\s]+/i,
  },
];

export function classifyIdeConfigFile(filename: string): IdeConfigKind | null {
  if (!filename) return null;
  const norm = filename.replace(/\\/g, "/");
  if (/(?:^|\/)\.vscode\/launch\.json$/i.test(norm)) return "vscode-launch";
  if (/(?:^|\/)\.vscode\/settings\.json$/i.test(norm)) return "vscode-settings";
  if (/(?:^|\/)\.idea\/runConfigurations\/[^/]+\.xml$/i.test(norm)) return "idea-run-config";
  if (/(?:^|\/)\.idea\/workspace\.xml$/i.test(norm)) return "idea-run-config";
  return null;
}

/**
 * Strips trailing commas cleanly outside JSON string literals so VS Code
 * JSONC config files parse reliably with standard `JSON.parse`.
 */
function stripJsonTrailingCommas(jsonc: string): string {
  let out = "";
  let inString = false;
  let escaped = false;

  for (let i = 0; i < jsonc.length; i++) {
    const ch = jsonc[i]!;
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === ",") {
      let j = i + 1;
      while (j < jsonc.length && /\s/.test(jsonc[j]!)) j++;
      if (jsonc[j] === "}" || jsonc[j] === "]") {
        continue;
      }
    }

    out += ch;
  }

  return out;
}

export function parseVscodeJsonc(raw: string): unknown {
  const withoutComments = stripJsonComments(raw);
  const withoutTrailingCommas = stripJsonTrailingCommas(withoutComments);
  return JSON.parse(withoutTrailingCommas);
}

function reconstructFileContent(file: FileChange): string {
  if (typeof file.content === "string" && file.content.length > 0) {
    return file.content;
  }
  const patch = file.patch ?? "";
  if (!patch.trim()) return "";
  const isDiff = patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"));
  if (!isDiff) return patch;

  const lines: string[] = [];
  for (const line of patch.replace(/\r\n/g, "\n").split("\n")) {
    if (line.startsWith("+++ ") || line.startsWith("--- ") || line.startsWith("@@")) continue;
    if (line.startsWith("+")) {
      lines.push(line.slice(1));
    } else if (!line.startsWith("-")) {
      lines.push(line.startsWith(" ") ? line.slice(1) : line);
    }
  }
  return lines.join("\n");
}

function findLineNumber(rawText: string, searchKey: string, searchValue?: string): number {
  const lines = rawText.replace(/\r\n/g, "\n").split("\n");
  if (searchKey && searchValue) {
    const valPrefix = searchValue.slice(0, Math.min(searchValue.length, 16));
    const exactIdx = lines.findIndex((l) => l.includes(searchKey) && l.includes(valPrefix));
    if (exactIdx >= 0) return exactIdx + 1;
  }
  if (searchValue) {
    const valPrefix = searchValue.slice(0, Math.min(searchValue.length, 20));
    const valIdx = lines.findIndex((l) => l.includes(valPrefix));
    if (valIdx >= 0) return valIdx + 1;
  }
  if (searchKey) {
    const keyIdx = lines.findIndex((l) => l.includes(searchKey));
    if (keyIdx >= 0) return keyIdx + 1;
  }
  return 1;
}

function isTemplateOrPlaceholder(val: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = val.trim();
  if (!trimmed || trimmed.length < 4) return true;
  if (TEMPLATE_OR_ENV_REF_RE.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

function detectPatternSecret(val: string): string | null {
  for (const item of EXTRA_TOKEN_PATTERNS) {
    if (item.re.test(val)) return item.name;
  }
  for (const fam of SECRET_FAMILIES) {
    if (fam.id === "quoted-secret-assignment") continue;
    fam.pattern.lastIndex = 0;
    if (fam.pattern.test(val)) {
      return fam.name;
    }
  }
  return null;
}

function evaluateKeyValueSecret(
  keyName: string,
  rawVal: unknown,
  configName: string,
  locationKind: "env" | "envFile" | "args",
  rawText: string,
  customPlaceholders: readonly string[],
): IdeCandidateFinding | null {
  if (typeof rawVal !== "string") return null;
  const trimmed = rawVal.trim();
  if (!trimmed) return null;

  // External envFile references without embedded credentials must never be flagged
  if (locationKind === "envFile") {
    const patternHit = detectPatternSecret(trimmed);
    if (!patternHit) {
      return null;
    }
    return {
      configName,
      locationKind,
      keyName,
      maskedValue: maskSecretValue(trimmed),
      rawSecret: trimmed,
      lineNumber: findLineNumber(rawText, keyName, trimmed),
      severity: "HIGH",
      reason: `Credential pattern (${patternHit}) embedded directly in \`${keyName}\` of configuration "${configName}"`,
    };
  }

  if (isTemplateOrPlaceholder(trimmed, customPlaceholders)) {
    return null;
  }

  const patternHit = detectPatternSecret(trimmed);
  if (patternHit) {
    return {
      configName,
      locationKind,
      keyName,
      maskedValue: maskSecretValue(trimmed),
      rawSecret: trimmed,
      lineNumber: findLineNumber(rawText, keyName, trimmed),
      severity: "HIGH",
      reason: `Exposed ${patternHit} inside \`${locationKind}\` (\`${keyName}\`) of configuration "${configName}"`,
    };
  }

  if (
    !NON_SECRET_VAR_RE.test(keyName) &&
    SENSITIVE_KEY_NAME_RE.test(keyName) &&
    trimmed.length >= 6
  ) {
    return {
      configName,
      locationKind,
      keyName,
      maskedValue: maskSecretValue(trimmed),
      rawSecret: trimmed,
      lineNumber: findLineNumber(rawText, keyName, trimmed),
      severity: "HIGH",
      reason: `Hardcoded credential for \`${keyName}\` inside \`${locationKind}\` of configuration "${configName}"`,
    };
  }

  return null;
}

function inspectArgsTokens(
  tokens: readonly string[],
  configName: string,
  rawText: string,
  customPlaceholders: readonly string[],
): IdeCandidateFinding[] {
  const results: IdeCandidateFinding[] = [];

  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!.trim();
    if (!token) continue;

    // 1. Direct token match inside any argument
    const directHit = detectPatternSecret(token);
    if (directHit) {
      const eqIdx = token.indexOf("=");
      const key = eqIdx > 0 ? token.slice(0, eqIdx) : "args";
      const val = eqIdx > 0 ? token.slice(eqIdx + 1) : token;
      if (!isTemplateOrPlaceholder(val, customPlaceholders)) {
        results.push({
          configName,
          locationKind: "args",
          keyName: key,
          maskedValue: maskSecretValue(val),
          rawSecret: val,
          lineNumber: findLineNumber(rawText, key, val),
          severity: "HIGH",
          reason: `Credential (${directHit}) passed in launch argument \`${key}\` of configuration "${configName}"`,
        });
        continue;
      }
    }

    // 2. --flag=value or -Dprop=value
    const eqMatch = /^(-{1,2}[A-Za-z0-9_.-]+)=(.+)$/.exec(token);
    if (eqMatch) {
      const flagName = eqMatch[1]!;
      const flagVal = eqMatch[2]!.replace(/^["']|["']$/g, "");
      if (
        SENSITIVE_KEY_NAME_RE.test(flagName) &&
        !isTemplateOrPlaceholder(flagVal, customPlaceholders)
      ) {
        results.push({
          configName,
          locationKind: "args",
          keyName: flagName,
          maskedValue: maskSecretValue(flagVal),
          rawSecret: flagVal,
          lineNumber: findLineNumber(rawText, flagName, flagVal),
          severity: "HIGH",
          reason: `Hardcoded credential in launch argument \`${flagName}\` of configuration "${configName}"`,
        });
        continue;
      }
    }

    // 3. Flag pair: ["--api-key", "<value>"]
    if (
      /^--?[A-Za-z0-9_-]+$/.test(token) &&
      SENSITIVE_KEY_NAME_RE.test(token) &&
      i + 1 < tokens.length
    ) {
      const nextVal = tokens[i + 1]!.trim().replace(/^["']|["']$/g, "");
      if (!nextVal.startsWith("-") && !isTemplateOrPlaceholder(nextVal, customPlaceholders)) {
        results.push({
          configName,
          locationKind: "args",
          keyName: token,
          maskedValue: maskSecretValue(nextVal),
          rawSecret: nextVal,
          lineNumber: findLineNumber(rawText, token, nextVal),
          severity: "HIGH",
          reason: `Hardcoded credential passed to launch flag \`${token}\` of configuration "${configName}"`,
        });
        i++;
      }
    }
  }

  return results;
}

function splitCommandArgs(argString: string): string[] {
  const args: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(argString)) !== null) {
    args.push(m[1] ?? m[2] ?? m[3] ?? "");
  }
  return args;
}

function scanVscodeLaunchJson(
  rawText: string,
  customPlaceholders: readonly string[],
): { candidates: IdeCandidateFinding[]; malformed: boolean } {
  let parsed: unknown;
  try {
    parsed = parseVscodeJsonc(rawText);
  } catch {
    return { candidates: [], malformed: true };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { candidates: [], malformed: true };
  }

  const root = parsed as Record<string, unknown>;
  const configs = Array.isArray(root.configurations) ? root.configurations : [];
  const candidates: IdeCandidateFinding[] = [];

  for (const rawCfg of configs) {
    if (!rawCfg || typeof rawCfg !== "object" || Array.isArray(rawCfg)) continue;
    const cfg = rawCfg as Record<string, unknown>;
    const configName =
      typeof cfg.name === "string" && cfg.name.trim() ? cfg.name.trim() : "Unnamed Configuration";

    // Inspect env object
    if (cfg.env && typeof cfg.env === "object" && !Array.isArray(cfg.env)) {
      for (const [k, v] of Object.entries(cfg.env as Record<string, unknown>)) {
        const hit = evaluateKeyValueSecret(k, v, configName, "env", rawText, customPlaceholders);
        if (hit) candidates.push(hit);
      }
    }

    // Inspect envFile (string or array) — path references are safe unless containing credential pattern
    const envFiles = Array.isArray(cfg.envFile)
      ? cfg.envFile
      : cfg.envFile !== undefined
        ? [cfg.envFile]
        : [];
    for (const ef of envFiles) {
      if (typeof ef === "string" && isEnvFilePathLike(ef.trim())) continue;
      const hit = evaluateKeyValueSecret(
        "envFile",
        ef,
        configName,
        "envFile",
        rawText,
        customPlaceholders,
      );
      if (hit) candidates.push(hit);
    }

    // Inspect args / runtimeArgs / vmArgs
    for (const argKey of ["args", "runtimeArgs", "vmArgs"] as const) {
      const rawArgs = cfg[argKey];
      const tokens = Array.isArray(rawArgs)
        ? rawArgs.filter((x): x is string => typeof x === "string")
        : typeof rawArgs === "string"
          ? splitCommandArgs(rawArgs)
          : [];
      if (tokens.length > 0) {
        candidates.push(...inspectArgsTokens(tokens, configName, rawText, customPlaceholders));
      }
    }
  }

  return { candidates, malformed: false };
}

function scanVscodeSettingsJson(
  rawText: string,
  customPlaceholders: readonly string[],
): { candidates: IdeCandidateFinding[]; malformed: boolean } {
  let parsed: unknown;
  try {
    parsed = parseVscodeJsonc(rawText);
  } catch {
    return { candidates: [], malformed: true };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { candidates: [], malformed: true };
  }

  const root = parsed as Record<string, unknown>;
  const candidates: IdeCandidateFinding[] = [];

  for (const [settingKey, settingVal] of Object.entries(root)) {
    const lowerKey = settingKey.toLowerCase();

    if (lowerKey.endsWith("envfile")) {
      if (typeof settingVal === "string" && !isEnvFilePathLike(settingVal.trim())) {
        const hit = evaluateKeyValueSecret(
          settingKey,
          settingVal,
          settingKey,
          "envFile",
          rawText,
          customPlaceholders,
        );
        if (hit) candidates.push(hit);
      }
      continue;
    }

    if (
      (lowerKey.includes(".env.") ||
        lowerKey.endsWith(".env") ||
        lowerKey.includes("envvars") ||
        lowerKey.includes("nodeenv") ||
        lowerKey.includes("extraenv")) &&
      settingVal &&
      typeof settingVal === "object" &&
      !Array.isArray(settingVal)
    ) {
      for (const [k, v] of Object.entries(settingVal as Record<string, unknown>)) {
        const hit = evaluateKeyValueSecret(k, v, settingKey, "env", rawText, customPlaceholders);
        if (hit) candidates.push(hit);
      }
      continue;
    }

    if (lowerKey.endsWith("args") || lowerKey.endsWith("vmargs")) {
      const tokens = Array.isArray(settingVal)
        ? settingVal.filter((x): x is string => typeof x === "string")
        : typeof settingVal === "string"
          ? splitCommandArgs(settingVal)
          : [];
      if (tokens.length > 0) {
        candidates.push(...inspectArgsTokens(tokens, settingKey, rawText, customPlaceholders));
      }
      continue;
    }

    // Direct secret or embedded credentials inside a top-level string setting (e.g. http.proxy)
    if (typeof settingVal === "string") {
      const patternHit = detectPatternSecret(settingVal);
      if (patternHit) {
        candidates.push({
          configName: settingKey,
          locationKind: "env",
          keyName: settingKey,
          maskedValue: maskSecretValue(settingVal),
          rawSecret: settingVal,
          lineNumber: findLineNumber(rawText, settingKey, settingVal),
          severity: "HIGH",
          reason: `Exposed ${patternHit} in VS Code setting "${settingKey}"`,
        });
      } else if (
        SENSITIVE_KEY_NAME_RE.test(settingKey) &&
        !isTemplateOrPlaceholder(settingVal, customPlaceholders) &&
        settingVal.trim().length >= 6
      ) {
        candidates.push({
          configName: settingKey,
          locationKind: "env",
          keyName: settingKey,
          maskedValue: maskSecretValue(settingVal),
          rawSecret: settingVal,
          lineNumber: findLineNumber(rawText, settingKey, settingVal),
          severity: "HIGH",
          reason: `Hardcoded credential in VS Code setting "${settingKey}"`,
        });
      }
    }
  }

  return { candidates, malformed: false };
}

function parseXmlAttributes(attrText: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const attrRe = /([A-Za-z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m: RegExpExecArray | null;
  while ((m = attrRe.exec(attrText)) !== null) {
    attrs[m[1]!] = (m[2] ?? m[3] ?? "").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
  }
  return attrs;
}

function scanIdeaRunConfigXml(
  rawText: string,
  customPlaceholders: readonly string[],
): { candidates: IdeCandidateFinding[]; malformed: boolean } {
  const trimmed = rawText.trim();
  // Detect clearly corrupted or non-XML content
  if (!trimmed.startsWith("<") || !trimmed.includes(">")) {
    return { candidates: [], malformed: true };
  }
  const openConfigs = (trimmed.match(/<configuration\b/g) ?? []).length;
  const closeConfigs = (trimmed.match(/<\/configuration>/g) ?? []).length;
  if (openConfigs > 0 && openConfigs !== closeConfigs) {
    return { candidates: [], malformed: true };
  }

  const candidates: IdeCandidateFinding[] = [];
  const configBlockRe = /<configuration\b([^>]*)>([\s\S]*?)<\/configuration>/gi;
  let cfgMatch: RegExpExecArray | null;
  let foundAnyConfigBlock = false;

  while ((cfgMatch = configBlockRe.exec(trimmed)) !== null) {
    foundAnyConfigBlock = true;
    const cfgAttrs = parseXmlAttributes(cfgMatch[1]!);
    const body = cfgMatch[2]!;
    const configName = cfgAttrs.name?.trim() || "Unnamed Idea Configuration";

    // Inspect <env name="..." value="..." />
    const envTagRe = /<env\b([^>]*?)\/?>/gi;
    let envMatch: RegExpExecArray | null;
    while ((envMatch = envTagRe.exec(body)) !== null) {
      const attrs = parseXmlAttributes(envMatch[1]!);
      const envName = attrs.name;
      const envVal = attrs.value;
      if (envName && envVal !== undefined) {
        const hit = evaluateKeyValueSecret(
          envName,
          envVal,
          configName,
          "env",
          rawText,
          customPlaceholders,
        );
        if (hit) candidates.push(hit);
      }
    }

    // Inspect argument / parameter <option name="..." value="..." />
    const optionTagRe = /<option\b([^>]*?)\/?>/gi;
    let optMatch: RegExpExecArray | null;
    while ((optMatch = optionTagRe.exec(body)) !== null) {
      const attrs = parseXmlAttributes(optMatch[1]!);
      const optName = attrs.name ?? "";
      const optVal = attrs.value ?? "";
      if (!optVal) continue;

      if (/^(?:PROGRAM_PARAMETERS|VM_PARAMETERS|COMMAND_LINE|ADDITIONAL_OPTIONS)$/i.test(optName)) {
        const tokens = splitCommandArgs(optVal);
        candidates.push(...inspectArgsTokens(tokens, configName, rawText, customPlaceholders));
      } else if (/envfile/i.test(optName)) {
        if (!isEnvFilePathLike(optVal.trim())) {
          const hit = evaluateKeyValueSecret(
            optName,
            optVal,
            configName,
            "envFile",
            rawText,
            customPlaceholders,
          );
          if (hit) candidates.push(hit);
        }
      }
    }
  }

  // Handle standalone snippet missing <configuration> wrapper only if it contains <env
  if (!foundAnyConfigBlock && !/<component\b/i.test(trimmed)) {
    return { candidates: [], malformed: true };
  }

  return { candidates, malformed: false };
}

/**
 * Scans `.vscode/launch.json`, `.vscode/settings.json`, and `.idea` XML run
 * configurations for exposed secrets in `env`, `envFile`, and arguments (#2997).
 */
export function inspectIdeConfigs(
  fileChanges: readonly FileChange[],
  options: IdeConfigRuleOptions = {},
): IdeConfigScanResult {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "ideConfig",
  );
  if (filter.familyDisabled || filter.isRuleDisabled(IDE_CONFIG_RULE_IDS.IDE_CONFIG_SECRET)) {
    return { findings: [], malformedFiles: [] };
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];

  const findings: ScanFinding[] = [];
  const malformedFiles: string[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    const kind = classifyIdeConfigFile(file.filename);
    if (!kind) continue;

    const rawText = reconstructFileContent(file);
    if (!rawText.trim()) continue;

    const outcome =
      kind === "vscode-launch"
        ? scanVscodeLaunchJson(rawText, customPlaceholders)
        : kind === "vscode-settings"
          ? scanVscodeSettingsJson(rawText, customPlaceholders)
          : scanIdeaRunConfigXml(rawText, customPlaceholders);

    if (outcome.malformed) {
      malformedFiles.push(file.filename);
      continue;
    }

    for (const item of outcome.candidates) {
      const dedupKey = `${file.filename}:${item.configName}:${item.keyName}:${item.lineNumber}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      const safeSnippet = maskFindingText(
        `config="${item.configName}" ${item.locationKind}.${item.keyName}=${item.maskedValue}`,
      );
      const remediation = [
        `1. Move \`${item.keyName}\` out of \`${file.filename}\` (configuration \`${item.configName}\`) into an untracked local \`.env\` file referenced via \`"envFile": "\${workspaceFolder}/.env"\` or \`\${env:VAR_NAME}\`.`,
        `2. Rotate the exposed credential immediately.`,
      ].join("\n");

      const standardFp = computeFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${IDE_CONFIG_RULE_IDS.IDE_CONFIG_SECRET}:${item.configName}:${item.keyName}`,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${IDE_CONFIG_RULE_IDS.IDE_CONFIG_SECRET}:${item.configName}:${item.keyName}`,
      );

      findings.push({
        type: "Secret",
        severity: item.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic IDE config rule: ${IDE_CONFIG_RULE_IDS.IDE_CONFIG_SECRET}`,
        fileLocation: file.filename,
        lineStart: item.lineNumber,
        lineEnd: item.lineNumber,
        codeSnippet: safeSnippet,
        description: `[${IDE_CONFIG_RULE_IDS.IDE_CONFIG_SECRET}] (CWE-798) ${item.reason} in \`${file.filename}\` (line ${item.lineNumber}).\n\n${remediation}`,
        remediation,
        guidance: remediation,
        cwe: "CWE-798",
        matchedSignatures: [IDE_CONFIG_RULE_IDS.IDE_CONFIG_SECRET],
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      });
    }
  }

  return { findings, malformedFiles };
}

export function runIdeConfigSecurityRules(
  fileChanges: readonly FileChange[],
  options: IdeConfigRuleOptions = {},
): ScanFinding[] {
  return inspectIdeConfigs(fileChanges, options).findings;
}
