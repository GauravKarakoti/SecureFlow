/**
 * Deterministic Data Platform & Analytics Credential Rules (#2991)
 *
 * Detects leaked credentials for analytics and managed data platforms that grant
 * bulk data access:
 *  1. Databricks personal access tokens (`SEC_DATA_DATABRICKS_TOKEN`)
 *  2. Snowflake connection strings & passwords (`SEC_DATA_SNOWFLAKE_CREDENTIALS`)
 *  3. Elasticsearch API keys (`SEC_DATA_ELASTICSEARCH_KEY`)
 *  4. Kafka SASL username/password pairs (`SEC_DATA_KAFKA_SASL_CREDENTIALS`)
 *  5. MongoDB Atlas programmatic API keys (`SEC_DATA_MONGODB_ATLAS_KEY`)
 *  6. PlanetScale service/branch/OAuth tokens (`SEC_DATA_PLANETSCALE_TOKEN`)
 *  7. Supabase service_role JWTs & secret keys (`SEC_DATA_SUPABASE_SERVICE_ROLE_JWT`)
 *
 * Explicitly recognises Supabase `anon` keys (`role: "anon"` JWTs and
 * `SUPABASE_ANON_KEY` / `sb_publishable_...`) as public and never flags them.
 * All credential findings carry HIGH severity, masked values, and platform-specific
 * remediation guidance.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const DATA_PLATFORM_RULE_IDS = {
  DATABRICKS_TOKEN: "SEC_DATA_DATABRICKS_TOKEN",
  SNOWFLAKE_CREDENTIALS: "SEC_DATA_SNOWFLAKE_CREDENTIALS",
  ELASTICSEARCH_KEY: "SEC_DATA_ELASTICSEARCH_KEY",
  KAFKA_SASL_CREDENTIALS: "SEC_DATA_KAFKA_SASL_CREDENTIALS",
  MONGODB_ATLAS_KEY: "SEC_DATA_MONGODB_ATLAS_KEY",
  PLANETSCALE_TOKEN: "SEC_DATA_PLANETSCALE_TOKEN",
  SUPABASE_SERVICE_ROLE_JWT: "SEC_DATA_SUPABASE_SERVICE_ROLE_JWT",
} as const;

export type DataPlatformRuleId =
  (typeof DATA_PLATFORM_RULE_IDS)[keyof typeof DATA_PLATFORM_RULE_IDS];

export interface DataPlatformRuleOptions {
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

interface PlatformMeta {
  ruleId: DataPlatformRuleId;
  platform: string;
  credentialLabel: string;
  severity: Severity;
  remediation: string;
}

const PLATFORM_META: Record<DataPlatformRuleId, PlatformMeta> = {
  [DATA_PLATFORM_RULE_IDS.DATABRICKS_TOKEN]: {
    ruleId: DATA_PLATFORM_RULE_IDS.DATABRICKS_TOKEN,
    platform: "Databricks",
    credentialLabel: "Databricks Personal Access Token",
    severity: "HIGH",
    remediation: [
      "1. Revoke the leaked Personal Access Token immediately in Databricks User Settings -> Developer -> Access tokens (or via the Tokens API).",
      "2. Replace personal tokens in automation and CI/CD pipelines with Databricks OAuth M2M service principals scoped to minimum workspace permissions.",
      "3. Store workspace credentials in a managed secret store (Databricks Secrets, AWS Secrets Manager, or GitHub Actions secrets) instead of source code.",
    ].join("\n"),
  },
  [DATA_PLATFORM_RULE_IDS.SNOWFLAKE_CREDENTIALS]: {
    ruleId: DATA_PLATFORM_RULE_IDS.SNOWFLAKE_CREDENTIALS,
    platform: "Snowflake",
    credentialLabel: "Snowflake Connection Credential / Password",
    severity: "HIGH",
    remediation: [
      "1. Rotate the Snowflake user's password immediately using `ALTER USER <user> SET PASSWORD = '<new-password>';`.",
      "2. Migrate service integrations away from password-based connection strings to RSA key-pair authentication (`AUTHENTICATOR=SNOWFLAKE_JWT`) or OAuth / workload identity.",
      "3. Inject connection credentials at runtime from an encrypted secret manager rather than embedding passwords in URIs, JDBC URLs, or config files.",
    ].join("\n"),
  },
  [DATA_PLATFORM_RULE_IDS.ELASTICSEARCH_KEY]: {
    ruleId: DATA_PLATFORM_RULE_IDS.ELASTICSEARCH_KEY,
    platform: "Elasticsearch",
    credentialLabel: "Elasticsearch API Key / Cluster Credential",
    severity: "HIGH",
    remediation: [
      "1. Invalidate the exposed API key immediately via `DELETE /_security/api_key` or Kibana -> Stack Management -> API Keys.",
      "2. Issue least-privilege replacement keys with explicit index and action role descriptors.",
      "3. Load API keys via environment variables or secret mounts instead of committing headers or client configs.",
    ].join("\n"),
  },
  [DATA_PLATFORM_RULE_IDS.KAFKA_SASL_CREDENTIALS]: {
    ruleId: DATA_PLATFORM_RULE_IDS.KAFKA_SASL_CREDENTIALS,
    platform: "Kafka",
    credentialLabel: "Kafka SASL Username/Password Pair",
    severity: "HIGH",
    remediation: [
      "1. Rotate the SASL/SCRAM password or cluster API secret immediately in your Kafka broker / Confluent / MSK credential store.",
      "2. Prefer `SASL_SSL` with mTLS certificates or `OAUTHBEARER` workload identity over static `PLAIN`/`SCRAM` password pairs.",
      "3. Supply `sasl.jaas.config` credentials dynamically from Vault, Kubernetes Secrets, or CI/CD environment injection.",
    ].join("\n"),
  },
  [DATA_PLATFORM_RULE_IDS.MONGODB_ATLAS_KEY]: {
    ruleId: DATA_PLATFORM_RULE_IDS.MONGODB_ATLAS_KEY,
    platform: "MongoDB Atlas",
    credentialLabel: "MongoDB Atlas Programmatic API Key",
    severity: "HIGH",
    remediation: [
      "1. Delete and rotate the compromised Programmatic API Key in MongoDB Atlas Access Manager -> Organization / Project API Keys.",
      "2. Restrict replacement keys with API IP access lists and minimum required project roles (avoid Organization Owner).",
      "3. Store `MONGODB_ATLAS_PRIVATE_KEY` in a secret manager or CI vault rather than repositories or shell scripts.",
    ].join("\n"),
  },
  [DATA_PLATFORM_RULE_IDS.PLANETSCALE_TOKEN]: {
    ruleId: DATA_PLATFORM_RULE_IDS.PLANETSCALE_TOKEN,
    platform: "PlanetScale",
    credentialLabel: "PlanetScale Service Token / Branch Password",
    severity: "HIGH",
    remediation: [
      "1. Revoke the leaked service token or delete the branch password immediately in PlanetScale Dashboard -> Settings -> Service tokens / Branches -> Passwords.",
      "2. Create minimal read/write scoped credentials per environment and rotate branch passwords after incidents.",
      "3. Provide `DATABASE_URL` and `PLANETSCALE_TOKEN` solely through runtime environment secret injection.",
    ].join("\n"),
  },
  [DATA_PLATFORM_RULE_IDS.SUPABASE_SERVICE_ROLE_JWT]: {
    ruleId: DATA_PLATFORM_RULE_IDS.SUPABASE_SERVICE_ROLE_JWT,
    platform: "Supabase",
    credentialLabel: "Supabase Service Role JWT / Secret Key",
    severity: "HIGH",
    remediation: [
      "1. Rotate the Supabase `service_role` / JWT secret immediately in Supabase Dashboard -> Project Settings -> API (leaking `service_role` bypasses all Row Level Security policies).",
      '2. Use only the public `anon` key (`role: "anon"`) or `sb_publishable_...` key in client-side code with strict PostgreSQL RLS rules.',
      "3. Keep `SUPABASE_SERVICE_ROLE_KEY` exclusively in trusted server-side secret stores.",
    ].join("\n"),
  },
};

const GENERIC_PLACEHOLDER_RE =
  /^(?:your[_-].*|placeholder.*|dummy.*|example.*|sample.*|changeme.*|replace[_-]me.*|test[_-](?:token|key|pass|secret).*|fake[_-].*|mock[_-].*|redacted|masked|none|null|undefined|externalbrowser|snowflake_jwt|oauth|oauthbearer|gssapi|dapi(?:placeholder|example|your|dummy|test)[a-f0-9_-]*|dapi0{16,}|pscale_(?:tkn|pw|oauth)_(?:placeholder|example|your|dummy|test|0{10,}|x{10,})[a-z0-9_-]*|sb_secret_(?:placeholder|example|your|dummy|test)[a-z0-9_-]*|\$\{[^}]+\}|\$\([^)]+\)|%[A-Z0-9_]+%|\$[A-Z_][A-Z0-9_]*$|<[^>\r\n]+>|process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv)/i;

const JWT_TOKEN_RE = /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g;

/**
 * Safely decodes the JSON payload segment of a JWT without throwing on malformed tokens.
 */
export function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const payloadSegment = parts[1];
  if (!payloadSegment || payloadSegment.length < 4) return null;

  try {
    const jsonText = Buffer.from(payloadSegment, "base64url").toString("utf8");
    const parsed: unknown = JSON.parse(jsonText);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Returns true when a JWT explicitly carries the public Supabase `anon` role claim.
 */
export function isSupabaseAnonJwt(token: string): boolean {
  const payload = decodeJwtPayload(token.trim());
  if (!payload) return false;
  return payload.role === "anon";
}

/**
 * Returns true when a JWT carries the privileged Supabase `service_role` claim.
 */
export function isSupabaseServiceRoleJwt(token: string): boolean {
  const payload = decodeJwtPayload(token.trim());
  if (!payload) return false;
  return payload.role === "service_role";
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
      // Fall through to line scan
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((content, idx) => ({ number: idx + 1, content, kind: "added" as const }));
}

function isSkippableValue(raw: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 4) return true;
  if (GENERIC_PLACEHOLDER_RE.test(trimmed)) return true;
  if (/^(?:[xX*.-]{6,}|0{8,}|12345678\d*)$/.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

function isDecodedElasticsearchPair(token: string): boolean {
  if (token.length < 16) return false;
  try {
    const decoded = Buffer.from(token, "base64").toString("utf8");
    const colonIdx = decoded.indexOf(":");
    if (colonIdx < 3 || colonIdx > decoded.length - 7) return false;
    const idPart = decoded.slice(0, colonIdx);
    const keyPart = decoded.slice(colonIdx + 1);
    return /^[A-Za-z0-9_-]{3,}$/.test(idPart) && /^[\x21-\x7e]{6,}$/.test(keyPart);
  } catch {
    return false;
  }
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

function execAll(pattern: RegExp, text: string, onMatch: (match: RegExpExecArray) => void): void {
  pattern.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = pattern.exec(text)) !== null) {
    if (m.index === pattern.lastIndex) pattern.lastIndex += 1;
    onMatch(m);
    if (!pattern.global) break;
  }
}

/**
 * Runs deterministic detectors for analytics and managed data platform credentials
 * (Databricks, Snowflake, Elasticsearch, Kafka SASL, MongoDB Atlas, PlanetScale,
 * and Supabase service_role JWTs while explicitly ignoring public anon keys) (#2991).
 */
export function runDataPlatformRules(
  fileChanges: readonly FileChange[],
  options: DataPlatformRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "dataPlatforms",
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
    ruleId: DataPlatformRuleId,
    rawSecret: string,
  ): void => {
    if (filter.isRuleDisabled(ruleId)) return;
    if (isSkippableValue(rawSecret, customPlaceholders)) return;

    const dedupKey = `${file.filename}:${line.number}:${ruleId}:${rawSecret}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);

    const meta = PLATFORM_META[ruleId];
    const maskedVal = maskSecretValue(rawSecret);
    const trimmedLine = line.content.trim();
    const maskedSnippet = maskFindingText(trimmedLine.split(rawSecret).join(maskedVal));
    const description = `[${meta.ruleId}] (${meta.platform} / CWE-798) Exposed ${meta.credentialLabel} (\`${maskedVal}\`) in \`${file.filename}\` (line ${line.number}).\n\n${meta.remediation}`;

    const standardFp = computeFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${meta.ruleId}:${maskedVal}`,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${meta.ruleId}:${maskedVal}`,
    );

    findings.push({
      type: "Secret",
      category: "secret",
      severity: meta.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic ${meta.platform} credential rule: ${meta.ruleId}`,
      fileLocation: file.filename,
      lineStart: line.number,
      lineEnd: line.number,
      codeSnippet: maskedSnippet,
      description,
      remediation: meta.remediation,
      guidance: meta.remediation,
      cwe: "CWE-798",
      matchedSignatures: [meta.ruleId],
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
    });
  };

  for (const file of fileChanges) {
    const normPath = file.filename.replace(/\\/g, "/");
    const lines = extractLines(file);
    if (lines.length === 0) continue;

    const fileText = lines.map((l) => l.content).join("\n");
    const fileLower = fileText.toLowerCase();

    const fileHasSnowflake = fileLower.includes("snowflake");
    const fileHasElastic = fileLower.includes("elastic") || fileLower.includes("@elastic/");
    const fileHasKafkaContext = /(?:kafka|sasl|confluent|scram|plainloginmodule)/i.test(fileText);
    const fileHasKafkaSaslUsername =
      fileHasKafkaContext &&
      lines.some((l) => {
        if (l.kind !== "added") return false;
        const m =
          /\b(?:KAFKA_SASL_USERNAME|SASL_USERNAME|KAFKA_USERNAME|sasl\.username|sasl_plain_username|sasl[._-]?username|username)\b["']?\s*[:=]\s*["']?([^\s"'\r\n;,}]+)["']?/i.exec(
            l.content,
          );
        if (!m?.[1]) return false;
        return !isSkippableValue(stripOuterQuotes(m[1]), customPlaceholders);
      });
    const fileHasAtlasContext =
      fileLower.includes("mongodbatlas") ||
      fileLower.includes("cloud.mongodb.com") ||
      fileLower.includes("atlas_public_key") ||
      fileLower.includes("mongodb_atlas_public_key");
    const fileHasAtlasPublicKey =
      /(?:MONGODB_ATLAS_PUBLIC_KEY|MONGODBATLAS_PUBLIC_KEY|ATLAS_PUBLIC_KEY|public_?key)\s*[:=]/i.test(
        fileText,
      );
    const isDatabricksCfg = /(?:^|\/)\.databrickscfg$/i.test(normPath);

    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;
      const text = line.content;
      const trimmed = text.trim();
      if (trimmed.startsWith("#") || trimmed.startsWith("//")) continue;

      // 1. Databricks PATs
      if (!filter.isRuleDisabled(DATA_PLATFORM_RULE_IDS.DATABRICKS_TOKEN)) {
        execAll(/\b(dapi[a-f0-9]{24,}(?:-\d+)?)\b/gi, text, (m) => {
          emitFinding(file, line, DATA_PLATFORM_RULE_IDS.DATABRICKS_TOKEN, m[1]!);
        });
        execAll(
          /\b(?:DATABRICKS_TOKEN|DATABRICKS_ACCESS_TOKEN|DATABRICKS_PAT)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{10,})["']?/gi,
          text,
          (m) => {
            emitFinding(
              file,
              line,
              DATA_PLATFORM_RULE_IDS.DATABRICKS_TOKEN,
              stripOuterQuotes(m[1]!),
            );
          },
        );
        if (isDatabricksCfg) {
          execAll(/^\s*token\s*[:=]\s*["']?([^\s"'\r\n#]{10,})["']?/gi, text, (m) => {
            emitFinding(
              file,
              line,
              DATA_PLATFORM_RULE_IDS.DATABRICKS_TOKEN,
              stripOuterQuotes(m[1]!),
            );
          });
        }
      }

      // 2. Snowflake connection strings & passwords
      if (!filter.isRuleDisabled(DATA_PLATFORM_RULE_IDS.SNOWFLAKE_CREDENTIALS)) {
        execAll(/\bsnowflake:\/\/[^/\s:@]+:([^/\s@]+)@[^\s"'`;]+/gi, text, (m) => {
          emitFinding(file, line, DATA_PLATFORM_RULE_IDS.SNOWFLAKE_CREDENTIALS, m[1]!);
        });
        if (/jdbc:snowflake:\/\//i.test(text)) {
          execAll(/[?&;]password=([^&\s;"']+)/gi, text, (m) => {
            emitFinding(file, line, DATA_PLATFORM_RULE_IDS.SNOWFLAKE_CREDENTIALS, m[1]!);
          });
        }
        execAll(
          /\b(?:SNOWFLAKE_PASSWORD|SNOWFLAKE_PWD)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{6,})["']?/gi,
          text,
          (m) => {
            emitFinding(
              file,
              line,
              DATA_PLATFORM_RULE_IDS.SNOWFLAKE_CREDENTIALS,
              stripOuterQuotes(m[1]!),
            );
          },
        );
        if (fileHasSnowflake && /snowflake/i.test(text)) {
          execAll(
            /(?:^|[;\s?&"'])(?:password|pwd)\s*=\s*["']?([^;\s"'\r\n&]{6,})["']?/gi,
            text,
            (m) => {
              emitFinding(
                file,
                line,
                DATA_PLATFORM_RULE_IDS.SNOWFLAKE_CREDENTIALS,
                stripOuterQuotes(m[1]!),
              );
            },
          );
        }
      }

      // 3. Elasticsearch API keys
      if (!filter.isRuleDisabled(DATA_PLATFORM_RULE_IDS.ELASTICSEARCH_KEY)) {
        execAll(
          /\b(?:Authorization|Proxy-Authorization)["']?\s*[:=]\s*["']?ApiKey\s+([A-Za-z0-9+/=_-]{16,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, DATA_PLATFORM_RULE_IDS.ELASTICSEARCH_KEY, m[1]!);
          },
        );
        execAll(/\bApiKey\s+([A-Za-z0-9+/=_-]{24,})/g, text, (m) => {
          const cand = m[1]!;
          if (fileHasElastic || isDecodedElasticsearchPair(cand)) {
            emitFinding(file, line, DATA_PLATFORM_RULE_IDS.ELASTICSEARCH_KEY, cand);
          }
        });
        execAll(
          /\b(?:ELASTICSEARCH_API_KEY|ELASTIC_API_KEY|ES_API_KEY|ELASTICSEARCH_PASSWORD|ELASTIC_PASSWORD)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{10,})["']?/gi,
          text,
          (m) => {
            emitFinding(
              file,
              line,
              DATA_PLATFORM_RULE_IDS.ELASTICSEARCH_KEY,
              stripOuterQuotes(m[1]!),
            );
          },
        );
        if (fileHasElastic) {
          execAll(
            /\b(?:apiKey|api_key)\b["']?\s*[:=]\s*["']([A-Za-z0-9+/=_-]{20,})["']/gi,
            text,
            (m) => {
              emitFinding(file, line, DATA_PLATFORM_RULE_IDS.ELASTICSEARCH_KEY, m[1]!);
            },
          );
        }
      }

      // 4. Kafka SASL username/password pairs
      if (!filter.isRuleDisabled(DATA_PLATFORM_RULE_IDS.KAFKA_SASL_CREDENTIALS)) {
        const hasLineSaslContext =
          /sasl|LoginModule|kafka/i.test(text) && /\busername\s*[:=]/i.test(text);
        if (hasLineSaslContext) {
          const userMatch = /\busername\s*[:=]\s*["']?([^\s"'\r\n;,}]+)["']?/i.exec(text);
          const userVal = userMatch ? stripOuterQuotes(userMatch[1]!) : "";
          if (userVal && !isSkippableValue(userVal, customPlaceholders)) {
            execAll(/\bpassword\s*[:=]\s*["']([^"'\r\n]{4,})["']/gi, text, (m) => {
              emitFinding(file, line, DATA_PLATFORM_RULE_IDS.KAFKA_SASL_CREDENTIALS, m[1]!);
            });
          }
        }
        if (fileHasKafkaSaslUsername) {
          execAll(
            /\b(?:KAFKA_SASL_PASSWORD|SASL_PASSWORD|KAFKA_PASSWORD|sasl\.password|sasl_plain_password|sasl[._-]?password)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;},]+)["']?/gi,
            text,
            (m) => {
              emitFinding(
                file,
                line,
                DATA_PLATFORM_RULE_IDS.KAFKA_SASL_CREDENTIALS,
                stripOuterQuotes(m[1]!),
              );
            },
          );
          if (!hasLineSaslContext) {
            execAll(/^\s*["']?password["']?\s*[:=]\s*["']([^"'\r\n]{6,})["']/gi, text, (m) => {
              emitFinding(file, line, DATA_PLATFORM_RULE_IDS.KAFKA_SASL_CREDENTIALS, m[1]!);
            });
          }
        }
      }

      // 5. MongoDB Atlas API keys
      if (!filter.isRuleDisabled(DATA_PLATFORM_RULE_IDS.MONGODB_ATLAS_KEY)) {
        execAll(
          /\b(?:MONGODB_ATLAS_PRIVATE_KEY|MONGODBATLAS_PRIVATE_KEY|ATLAS_PRIVATE_KEY|MONGODB_ATLAS_API_KEY|ATLAS_API_KEY|atlas_private_key)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{10,})["']?/gi,
          text,
          (m) => {
            emitFinding(
              file,
              line,
              DATA_PLATFORM_RULE_IDS.MONGODB_ATLAS_KEY,
              stripOuterQuotes(m[1]!),
            );
          },
        );
        if (/cloud\.mongodb\.com\/api\/atlas/i.test(text)) {
          execAll(/-u\s+["']?([^:\s"']+):([^\s"']+)["']?/gi, text, (m) => {
            emitFinding(file, line, DATA_PLATFORM_RULE_IDS.MONGODB_ATLAS_KEY, m[2]!);
          });
        }
        if (fileHasAtlasContext && fileHasAtlasPublicKey) {
          execAll(/\bprivate_?[Kk]ey\b["']?\s*[:=]\s*["']([A-Za-z0-9_-]{16,})["']/gi, text, (m) => {
            emitFinding(file, line, DATA_PLATFORM_RULE_IDS.MONGODB_ATLAS_KEY, m[1]!);
          });
        }
      }

      // 6. PlanetScale tokens
      if (!filter.isRuleDisabled(DATA_PLATFORM_RULE_IDS.PLANETSCALE_TOKEN)) {
        execAll(/\b(pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_=-]{16,})\b/g, text, (m) => {
          emitFinding(file, line, DATA_PLATFORM_RULE_IDS.PLANETSCALE_TOKEN, m[1]!);
        });
        execAll(/\bmysql(?:2)?:\/\/[^/\s:@]+:([^/\s@]+)@[^\s"'`;]*\.psdb\.cloud\b/gi, text, (m) => {
          emitFinding(file, line, DATA_PLATFORM_RULE_IDS.PLANETSCALE_TOKEN, m[1]!);
        });
        execAll(
          /\b(?:PLANETSCALE_TOKEN|PLANETSCALE_SERVICE_TOKEN|PLANETSCALE_API_TOKEN|PLANETSCALE_PASSWORD|PSCALE_SERVICE_TOKEN)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{10,})["']?/gi,
          text,
          (m) => {
            emitFinding(
              file,
              line,
              DATA_PLATFORM_RULE_IDS.PLANETSCALE_TOKEN,
              stripOuterQuotes(m[1]!),
            );
          },
        );
      }

      // 7. Supabase service_role JWTs & secret keys (explicitly exempt anon / publishable keys)
      if (!filter.isRuleDisabled(DATA_PLATFORM_RULE_IDS.SUPABASE_SERVICE_ROLE_JWT)) {
        const lineJwts: string[] = [];
        let hasAnonJwtOnLine = false;
        execAll(JWT_TOKEN_RE, text, (m) => {
          const token = m[1]!;
          lineJwts.push(token);
          if (isSupabaseAnonJwt(token)) {
            hasAnonJwtOnLine = true;
            return;
          }
          if (isSupabaseServiceRoleJwt(token)) {
            emitFinding(file, line, DATA_PLATFORM_RULE_IDS.SUPABASE_SERVICE_ROLE_JWT, token);
          }
        });

        execAll(/\b(sb_secret_[A-Za-z0-9_-]{20,})\b/g, text, (m) => {
          emitFinding(file, line, DATA_PLATFORM_RULE_IDS.SUPABASE_SERVICE_ROLE_JWT, m[1]!);
        });

        if (!hasAnonJwtOnLine) {
          execAll(
            /\b(?:SUPABASE_SERVICE_ROLE_KEY|SUPABASE_SERVICE_KEY)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{12,})["']?/gi,
            text,
            (m) => {
              const rawVal = stripOuterQuotes(m[1]!);
              if (isSupabaseAnonJwt(rawVal)) return;
              if (lineJwts.includes(rawVal) && isSupabaseServiceRoleJwt(rawVal)) return;
              emitFinding(file, line, DATA_PLATFORM_RULE_IDS.SUPABASE_SERVICE_ROLE_JWT, rawVal);
            },
          );
        }
      }
    }
  }

  return findings;
}
