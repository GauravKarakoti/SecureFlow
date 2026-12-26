/**
 * Deterministic Application Framework Session & Encryption Secret Rules (#3066)
 *
 * Detects hardcoded framework secrets that guard session signing, cookies, CSRF
 * protection, and symmetric payload encryption:
 *  1. Django `SECRET_KEY` (`SEC_FRAMEWORK_DJANGO_SECRET_KEY`)
 *  2. Ruby on Rails `master.key`, `credentials/*.key`, `RAILS_MASTER_KEY`, and `secrets.yml` `secret_key_base` (`SEC_FRAMEWORK_RAILS_SECRET`)
 *  3. Laravel `APP_KEY` (`SEC_FRAMEWORK_LARAVEL_APP_KEY`)
 *  4. WordPress `wp-config.php` auth keys & salts (`SEC_FRAMEWORK_WORDPRESS_SALTS`)
 *
 * Safeguards:
 *  - Ignores environment variable lookups (`os.environ`, `os.getenv`, `ENV[...]`, `<%= ENV[...] %>`,
 *    `env('APP_KEY')`, `getenv(...)`, `$_ENV`, `${...}`, `process.env`).
 *  - Ignores documented framework placeholder literals (`put your unique phrase here`,
 *    `SomeRandomString`, `changeme`, `YOUR_SECRET_KEY`, etc.).
 *  - Explains session/encryption rotation impact in every finding and masks values everywhere.
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const FRAMEWORK_SECRET_RULE_IDS = {
  DJANGO_SECRET_KEY: "SEC_FRAMEWORK_DJANGO_SECRET_KEY",
  RAILS_SECRET: "SEC_FRAMEWORK_RAILS_SECRET",
  LARAVEL_APP_KEY: "SEC_FRAMEWORK_LARAVEL_APP_KEY",
  WORDPRESS_SALTS: "SEC_FRAMEWORK_WORDPRESS_SALTS",
} as const;

export type FrameworkSecretRuleId =
  (typeof FRAMEWORK_SECRET_RULE_IDS)[keyof typeof FRAMEWORK_SECRET_RULE_IDS];

export interface FrameworkSecretRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

interface FrameworkMeta {
  ruleId: FrameworkSecretRuleId;
  framework: string;
  severity: Severity;
  rotationImpact: string;
  remediation: string;
}

const FRAMEWORK_META: Record<FrameworkSecretRuleId, FrameworkMeta> = {
  [FRAMEWORK_SECRET_RULE_IDS.DJANGO_SECRET_KEY]: {
    ruleId: FRAMEWORK_SECRET_RULE_IDS.DJANGO_SECRET_KEY,
    framework: "Django",
    severity: "CRITICAL",
    rotationImpact:
      "Rotation impact: Rotating Django `SECRET_KEY` immediately invalidates all active signed sessions, password reset links, CSRF tokens, and signed messages (`django.core.signing`); use `SECRET_KEY_FALLBACKS` during staged rotation to preserve existing sessions temporarily.",
    remediation: [
      "1. Generate a fresh cryptographically random 50+ character Django `SECRET_KEY` and remove the literal from source control.",
      "2. Load `SECRET_KEY = os.environ['DJANGO_SECRET_KEY']` from runtime secrets, and configure `SECRET_KEY_FALLBACKS` temporarily if zero-downtime session rotation is required.",
    ].join("\n"),
  },
  [FRAMEWORK_SECRET_RULE_IDS.RAILS_SECRET]: {
    ruleId: FRAMEWORK_SECRET_RULE_IDS.RAILS_SECRET,
    framework: "Ruby on Rails",
    severity: "CRITICAL",
    rotationImpact:
      "Rotation impact: Rotating Rails `secret_key_base` invalidates all signed/encrypted cookies and active user sessions (`cookies_rotations` can ease transition); rotating `master.key` invalidates encrypted `credentials.yml.enc` payloads until re-encrypted with the new key.",
    remediation: [
      "1. Remove `config/master.key` / `config/credentials/*.key` from Git (`git rm --cached config/master.key`) and rotate `RAILS_MASTER_KEY` and `secret_key_base`.",
      "2. Reference `<%= ENV['SECRET_KEY_BASE'] %>` in `config/secrets.yml` and inject `RAILS_MASTER_KEY` via runtime environment secrets.",
    ].join("\n"),
  },
  [FRAMEWORK_SECRET_RULE_IDS.LARAVEL_APP_KEY]: {
    ruleId: FRAMEWORK_SECRET_RULE_IDS.LARAVEL_APP_KEY,
    framework: "Laravel",
    severity: "CRITICAL",
    rotationImpact:
      "Rotation impact: Rotating Laravel `APP_KEY` immediately logs out users by invalidating encrypted cookies/sessions and renders existing `Crypt::encrypt` payloads unreadable unless prior keys are added to `APP_PREVIOUS_KEYS` (`config('app.previous_keys')`).",
    remediation: [
      "1. Generate a fresh key with `php artisan key:generate`, add previous keys briefly to `APP_PREVIOUS_KEYS` if decrypting historical data, and remove `.env` / hardcoded keys from Git.",
      "2. Read `'key' => env('APP_KEY')` in `config/app.php` rather than embedding literals.",
    ].join("\n"),
  },
  [FRAMEWORK_SECRET_RULE_IDS.WORDPRESS_SALTS]: {
    ruleId: FRAMEWORK_SECRET_RULE_IDS.WORDPRESS_SALTS,
    framework: "WordPress",
    severity: "HIGH",
    rotationImpact:
      "Rotation impact: Rotating WordPress `wp-config.php` keys and salts invalidates all active browser authentication cookies and nonces, immediately signing out all logged-in users and administrators.",
    remediation: [
      "1. Generate fresh keys and salts from https://api.wordpress.org/secret-key/1.1/salt/ to invalidate any forged or captured session cookies.",
      "2. Load WordPress salts in `wp-config.php` from environment variables (`getenv('WP_AUTH_KEY')`) or an untracked outside-webroot file.",
    ].join("\n"),
  },
};

const ENV_LOOKUP_RIGHT_SIDE_RE =
  /^(?:os\.(?:environ|getenv)\b|getenv\b|env\s*\(|ENV\s*\[|process\.env\b|import\.meta\.env\b|\$_ENV\b|\$_SERVER\b|<%=|\$\{|%[A-Z0-9_]+%$|\$[A-Z_][A-Z0-9_]*$|<[^>\r\n]+>)/i;

const FRAMEWORK_PLACEHOLDER_RE =
  /^(?:your[_-][A-Za-z0-9_-]*|placeholder[A-Za-z0-9_-]*|dummy[A-Za-z0-9_-]*|example[A-Za-z0-9_-]*|sample[A-Za-z0-9_-]*|changeme[A-Za-z0-9_-]*|replace[_-]me[A-Za-z0-9_-]*|put your unique phrase here|SomeRandomString(?:With32Characters)?|django-insecure-(?:your|placeholder|example|changeme|test)[A-Za-z0-9_-]*|base64:(?:your|placeholder|example|dummy|0{16,})[A-Za-z0-9+/=_-]*|secret-key-placeholder|super-secret-placeholder|redacted|masked|none|null|undefined)$/i;

// 1. Django SECRET_KEY
const DJANGO_CTX_RE =
  /\b(?:django|DJANGO_|INSTALLED_APPS|MIDDLEWARE|ROOT_URLCONF|WSGI_APPLICATION|DATABASES|ALLOWED_HOSTS|SECRET_KEY_FALLBACKS)\b/i;
const DJANGO_SECRET_KEY_LITERAL_RE =
  /^[ \t]*(?:SECRET_KEY|DJANGO_SECRET_KEY)[ \t]*=[ \t]*(["'])([^"'\r\n]{12,256})\1/;
const DJANGO_ENV_SECRET_KEY_RE =
  /\bDJANGO_SECRET_KEY\b[ \t]*=[ \t]*["']?([^\s"'`\r\n#;]{12,256})["']?/;

// 2. Rails master.key / secrets.yml / secret_key_base
const RAILS_HEX_KEY_RE = /^[a-f0-9]{32,128}$/i;
const RAILS_MASTER_KEY_ENV_RE =
  /\bRAILS_MASTER_KEY\b["']?[ \t]*[:=][ \t]*["']?([a-f0-9]{32,128}|[^\s"'`\r\n#;]{16,128})["']?/i;
const RAILS_SECRET_KEY_BASE_RE =
  /\bsecret_key_base\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{16,256})["']?/i;

// 3. Laravel APP_KEY
const LARAVEL_ENV_APP_KEY_RE =
  /^[ \t]*APP_KEY[ \t]*=[ \t]*["']?(base64:[A-Za-z0-9+/=]{16,128}|[^\s"'`\r\n#;]{24,128})["']?/;
const LARAVEL_PHP_CONFIG_RE =
  /["']key["'][ \t]*=>[ \t]*(?:env\([^)]+\)[ \t]*,[ \t]*)?["'](base64:[A-Za-z0-9+/=]{16,128}|[A-Za-z0-9+/=_-]{24,128})["']/;

// 4. WordPress wp-config.php keys & salts
const WP_DEFINE_SALT_RE =
  /^[ \t]*define\([ \t]*(["'])(AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT)\1[ \t]*,[ \t]*([^)\r\n]{1,256})\)/i;
const WP_ENV_SALT_RE =
  /\b(WP_(?:AUTH|SECURE_AUTH|LOGGED_IN|NONCE)_(?:KEY|SALT)|AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT)\b[ \t]*=[ \t]*["']?([^"'\r\n#;]{16,256})["']?/i;

const MAX_SCAN_LINES = 4000;
const MAX_LINE_CHARS = 8192;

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
      // Fall through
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

function stripOuterQuotes(val: string): string {
  const trimmed = val.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith("`") && trimmed.endsWith("`")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isLowEntropyRepeats(val: string): boolean {
  if (/^(.)\1{9,}$/.test(val)) return true;
  const unique = new Set(val).size;
  return val.length >= 16 && unique <= 3;
}

function isEnvLookupOrPlaceholder(
  rawExprOrVal: string,
  customPlaceholders: readonly string[],
): boolean {
  const trimmed = rawExprOrVal.trim();
  if (!trimmed) return true;
  if (ENV_LOOKUP_RIGHT_SIDE_RE.test(trimmed)) return true;

  const unquoted = stripOuterQuotes(trimmed).trim();
  if (!unquoted || unquoted.length < 12) return true;
  if (ENV_LOOKUP_RIGHT_SIDE_RE.test(unquoted)) return true;
  if (FRAMEWORK_PLACEHOLDER_RE.test(unquoted)) return true;
  if (isLowEntropyRepeats(unquoted)) return true;
  if (/^(?:[xX*.-]{6,}|0{8,}|12345678\d*)$/.test(unquoted)) return true;
  if (isPlaceholder(unquoted, [...customPlaceholders])) return true;
  return false;
}

function isExampleFile(filename: string): boolean {
  const lower = filename.trim().toLowerCase();
  return (
    lower.includes(".example") ||
    lower.includes(".sample") ||
    lower.includes(".template") ||
    lower.endsWith("wp-config-sample.php")
  );
}

/**
 * Runs deterministic detectors for hardcoded Django `SECRET_KEY`, Rails `master.key`
 * / `secrets.yml`, Laravel `APP_KEY`, and WordPress `wp-config.php` keys and salts (#3066).
 */
export function runFrameworkSecretRules(
  fileChanges: readonly FileChange[],
  options: FrameworkSecretRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "frameworkSecrets",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  const emitFinding = (
    file: FileChange,
    line: AnalyzedLine,
    ruleId: FrameworkSecretRuleId,
    label: string,
    rawSecret: string,
  ): void => {
    if (filter.isRuleDisabled(ruleId)) return;
    if (isEnvLookupOrPlaceholder(rawSecret, customPlaceholders)) return;

    const cleaned = stripOuterQuotes(rawSecret).trim();
    const dedupKey = `${file.filename}:${line.number}:${ruleId}:${cleaned}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);

    const meta = FRAMEWORK_META[ruleId];
    const maskedVal = maskSecretValue(cleaned);
    const trimmedLine = line.content.trim();
    const maskedSnippet = maskFindingText(trimmedLine.split(cleaned).join(maskedVal));
    const fullRemediation = `${meta.rotationImpact}\n\n${meta.remediation}`;
    const description = `[${meta.ruleId}] (${meta.framework} / CWE-798) Hardcoded ${label} (\`${maskedVal}\`) in \`${file.filename}\` (line ${line.number}).\n\n${meta.rotationImpact}\n\n${meta.remediation}`;

    const fpKey = `${meta.ruleId}:${label}:${maskedVal}`;
    const standardFp = computeFingerprint(repositoryId, file.filename, "Secret", fpKey);
    const dynFp = computeDynamicFingerprint(repositoryId, file.filename, "Secret", fpKey);

    findings.push({
      type: "Secret",
      category: "secret",
      severity: meta.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic ${meta.framework} session/encryption secret rule: ${meta.ruleId}`,
      fileLocation: file.filename,
      lineStart: line.number,
      lineEnd: line.number,
      codeSnippet: maskedSnippet,
      description,
      remediation: fullRemediation,
      guidance: fullRemediation,
      cwe: "CWE-798",
      matchedSignatures: [meta.ruleId],
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
    });
  };

  for (const file of fileChanges) {
    if (isExampleFile(file.filename)) continue;

    const lines = extractLines(file);
    if (lines.length === 0) continue;

    const normPath = file.filename.trim().replace(/\\/g, "/");
    const lowerPath = normPath.toLowerCase();
    const baseName = path.posix.basename(lowerPath);
    const fileText = `${file.filename}\n${lines.map((l) => l.content).join("\n")}`;

    const isDjangoFile =
      lowerPath.endsWith(".py") && (DJANGO_CTX_RE.test(fileText) || baseName.includes("settings"));
    const isRailsMasterKeyFile =
      baseName === "master.key" ||
      (lowerPath.includes("credentials/") && baseName.endsWith(".key"));
    const isRailsSecretsOrConfig =
      baseName === "secrets.yml" ||
      baseName === "secrets.yaml" ||
      baseName.includes("rails-secrets.") ||
      lowerPath.endsWith(".rb") ||
      lowerPath.includes("/config/");
    const isLaravelFile =
      baseName.startsWith(".env") ||
      baseName.endsWith(".env") ||
      lowerPath.endsWith("/config/app.php") ||
      baseName === "app.php" ||
      /\bAPP_NAME\b.*\bLaravel\b|\bIlluminate\\/i.test(fileText);
    const isWordpressFile =
      baseName.includes("wp-config") ||
      lowerPath.endsWith(".php") ||
      baseName.startsWith(".env") ||
      baseName.endsWith(".env");

    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;
      const text = line.content;
      const trimmed = text.trim();
      if (trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.startsWith("*")) continue;

      // 1. Django SECRET_KEY
      if (!filter.isRuleDisabled(FRAMEWORK_SECRET_RULE_IDS.DJANGO_SECRET_KEY)) {
        const djangoEnv = DJANGO_ENV_SECRET_KEY_RE.exec(text);
        if (djangoEnv) {
          emitFinding(
            file,
            line,
            FRAMEWORK_SECRET_RULE_IDS.DJANGO_SECRET_KEY,
            "Django `SECRET_KEY`",
            djangoEnv[1]!,
          );
        } else if (isDjangoFile) {
          const djangoLit = DJANGO_SECRET_KEY_LITERAL_RE.exec(text);
          if (djangoLit) {
            emitFinding(
              file,
              line,
              FRAMEWORK_SECRET_RULE_IDS.DJANGO_SECRET_KEY,
              "Django `SECRET_KEY`",
              djangoLit[2]!,
            );
          }
        }
      }

      // 2. Rails master.key & secrets.yml
      if (!filter.isRuleDisabled(FRAMEWORK_SECRET_RULE_IDS.RAILS_SECRET)) {
        if (isRailsMasterKeyFile && RAILS_HEX_KEY_RE.test(trimmed)) {
          emitFinding(
            file,
            line,
            FRAMEWORK_SECRET_RULE_IDS.RAILS_SECRET,
            "Rails `master.key`",
            trimmed,
          );
        }
        const railsMasterEnv = RAILS_MASTER_KEY_ENV_RE.exec(text);
        if (railsMasterEnv) {
          emitFinding(
            file,
            line,
            FRAMEWORK_SECRET_RULE_IDS.RAILS_SECRET,
            "Rails `RAILS_MASTER_KEY`",
            railsMasterEnv[1]!,
          );
        }
        if (isRailsSecretsOrConfig) {
          const railsBase = RAILS_SECRET_KEY_BASE_RE.exec(text);
          if (railsBase) {
            emitFinding(
              file,
              line,
              FRAMEWORK_SECRET_RULE_IDS.RAILS_SECRET,
              "Rails `secret_key_base`",
              railsBase[1]!,
            );
          }
        }
      }

      // 3. Laravel APP_KEY
      if (!filter.isRuleDisabled(FRAMEWORK_SECRET_RULE_IDS.LARAVEL_APP_KEY)) {
        if (isLaravelFile) {
          const larEnv = LARAVEL_ENV_APP_KEY_RE.exec(text);
          if (larEnv) {
            emitFinding(
              file,
              line,
              FRAMEWORK_SECRET_RULE_IDS.LARAVEL_APP_KEY,
              "Laravel `APP_KEY`",
              larEnv[1]!,
            );
          }
          const larPhp = LARAVEL_PHP_CONFIG_RE.exec(text);
          if (larPhp) {
            emitFinding(
              file,
              line,
              FRAMEWORK_SECRET_RULE_IDS.LARAVEL_APP_KEY,
              "Laravel `app.key`",
              larPhp[1]!,
            );
          }
        }
      }

      // 4. WordPress wp-config.php keys & salts
      if (!filter.isRuleDisabled(FRAMEWORK_SECRET_RULE_IDS.WORDPRESS_SALTS) && isWordpressFile) {
        const wpDef = WP_DEFINE_SALT_RE.exec(text);
        if (wpDef) {
          const constName = wpDef[2]!;
          const rawArg = wpDef[3]!.trim();
          if (
            (rawArg.startsWith("'") && rawArg.endsWith("'")) ||
            (rawArg.startsWith('"') && rawArg.endsWith('"'))
          ) {
            emitFinding(
              file,
              line,
              FRAMEWORK_SECRET_RULE_IDS.WORDPRESS_SALTS,
              `WordPress \`${constName}\``,
              stripOuterQuotes(rawArg),
            );
          }
        }
        const wpEnv = WP_ENV_SALT_RE.exec(text);
        if (wpEnv && baseName.startsWith(".env")) {
          emitFinding(
            file,
            line,
            FRAMEWORK_SECRET_RULE_IDS.WORDPRESS_SALTS,
            `WordPress \`${wpEnv[1]}\``,
            wpEnv[2]!,
          );
        }
      }
    }
  }

  return findings;
}
