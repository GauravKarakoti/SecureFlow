/**
 * Deterministic Extended Cloud Provider Credential Rules (#2988)
 *
 * Detects leaked access keys, API signing keys, and API tokens for cloud
 * providers beyond the hyperscalers already covered by core secret rules:
 *  1. Alibaba Cloud AccessKey pairs (`SEC_CLOUD_ALIBABA_ACCESS_KEY`)
 *  2. Tencent Cloud SecretId/SecretKey (`SEC_CLOUD_TENCENT_SECRET`)
 *  3. Huawei Cloud AK/SK (`SEC_CLOUD_HUAWEI_SECRET`)
 *  4. Oracle Cloud Infrastructure (OCI) API signing keys (`SEC_CLOUD_ORACLE_SIGNING_KEY`)
 *  5. IBM Cloud API keys (`SEC_CLOUD_IBM_CLOUD_KEY`)
 *  6. Linode Personal Access Tokens (`SEC_CLOUD_LINODE_TOKEN`)
 *  7. Vultr API tokens (`SEC_CLOUD_VULTR_TOKEN`)
 *  8. Scaleway secret tokens (`SEC_CLOUD_SCALEWAY_TOKEN`)
 *
 * Uses key-name/context proximity whenever the raw format is ambiguous (e.g.
 * UUIDs, 64-hex digests, or unprefixed strings), supports documented example key
 * allowlisting (`allowlist` + `customPlaceholders`), registers each detector
 * explicitly with its provider name, and masks leaked values.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const CLOUD_PROVIDER_RULE_IDS = {
  ALIBABA_ACCESS_KEY: "SEC_CLOUD_ALIBABA_ACCESS_KEY",
  TENCENT_SECRET: "SEC_CLOUD_TENCENT_SECRET",
  HUAWEI_SECRET: "SEC_CLOUD_HUAWEI_SECRET",
  ORACLE_SIGNING_KEY: "SEC_CLOUD_ORACLE_SIGNING_KEY",
  IBM_CLOUD_KEY: "SEC_CLOUD_IBM_CLOUD_KEY",
  LINODE_TOKEN: "SEC_CLOUD_LINODE_TOKEN",
  VULTR_TOKEN: "SEC_CLOUD_VULTR_TOKEN",
  SCALEWAY_TOKEN: "SEC_CLOUD_SCALEWAY_TOKEN",
} as const;

export type CloudProviderRuleId =
  (typeof CLOUD_PROVIDER_RULE_IDS)[keyof typeof CLOUD_PROVIDER_RULE_IDS];

export interface CloudProviderRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
  /** Explicit allowlist entries (such as documented example keys) that must not be flagged. */
  allowlist?: readonly string[];
}

export interface RegisteredCloudProviderDetector {
  readonly ruleId: CloudProviderRuleId;
  readonly providerName: string;
  readonly credentialLabel: string;
  readonly severity: Severity;
  readonly remediation: string;
}

export const CLOUD_PROVIDER_DETECTORS: readonly RegisteredCloudProviderDetector[] = [
  {
    ruleId: CLOUD_PROVIDER_RULE_IDS.ALIBABA_ACCESS_KEY,
    providerName: "Alibaba Cloud",
    credentialLabel: "Alibaba Cloud AccessKey ID / Secret",
    severity: "HIGH",
    remediation: [
      "1. Disable and delete the compromised Alibaba Cloud AccessKey pair immediately in the RAM Console -> AccessKey Management.",
      "2. Replace static RAM user AccessKeys with RAM Roles / STS temporary credentials or OIDC workload identity.",
      "3. Review ActionTrail logs for unauthorized API calls.",
    ].join("\n"),
  },
  {
    ruleId: CLOUD_PROVIDER_RULE_IDS.TENCENT_SECRET,
    providerName: "Tencent Cloud",
    credentialLabel: "Tencent Cloud SecretId / SecretKey",
    severity: "HIGH",
    remediation: [
      "1. Disable and revoke the leaked Tencent Cloud SecretId/SecretKey immediately in CAM Console -> API Key Management.",
      "2. Use CAM Roles and temporary STS tokens instead of long-lived SecretId/SecretKey pairs.",
      "3. Inspect CloudAudit logs for unexpected activity.",
    ].join("\n"),
  },
  {
    ruleId: CLOUD_PROVIDER_RULE_IDS.HUAWEI_SECRET,
    providerName: "Huawei Cloud",
    credentialLabel: "Huawei Cloud Access Key (AK/SK)",
    severity: "HIGH",
    remediation: [
      "1. Delete and rotate the exposed Huawei Cloud AK/SK immediately in IAM -> My Credentials -> Access Keys.",
      "2. Use IAM Agencies / temporary security credentials for ECS, CCE, and CI/CD workloads.",
      "3. Audit CTS (Cloud Trace Service) logs for unauthorized calls.",
    ].join("\n"),
  },
  {
    ruleId: CLOUD_PROVIDER_RULE_IDS.ORACLE_SIGNING_KEY,
    providerName: "Oracle Cloud",
    credentialLabel: "Oracle Cloud Infrastructure (OCI) API Signing Key",
    severity: "HIGH",
    remediation: [
      "1. Remove the API signing public key fingerprint from OCI Console -> Identity -> Users -> API Keys immediately.",
      "2. Generate a new RSA signing key pair stored strictly in a local/CI secret store rather than committing private keys or passphrases.",
      "3. Prefer OCI Instance Principals or Resource Principals for compute workloads.",
    ].join("\n"),
  },
  {
    ruleId: CLOUD_PROVIDER_RULE_IDS.IBM_CLOUD_KEY,
    providerName: "IBM Cloud",
    credentialLabel: "IBM Cloud API Key",
    severity: "HIGH",
    remediation: [
      "1. Delete or lock the leaked IBM Cloud API key immediately in IBM Cloud Console -> Manage -> Access (IAM) -> API keys.",
      "2. Use IBM Cloud Trusted Profiles or service IDs scoped with least-privilege IAM policies.",
      "3. Store IBM Cloud API keys exclusively in Secrets Manager or CI secret variables.",
    ].join("\n"),
  },
  {
    ruleId: CLOUD_PROVIDER_RULE_IDS.LINODE_TOKEN,
    providerName: "Linode",
    credentialLabel: "Linode Personal Access Token",
    severity: "HIGH",
    remediation: [
      "1. Revoke the leaked Linode Personal Access Token immediately in Cloud Manager -> My Profile -> API Tokens.",
      "2. Create an expiry-bounded replacement token scoped only to required Linode resources.",
      "3. Inject `LINODE_TOKEN` at runtime from CI/CD secrets.",
    ].join("\n"),
  },
  {
    ruleId: CLOUD_PROVIDER_RULE_IDS.VULTR_TOKEN,
    providerName: "Vultr",
    credentialLabel: "Vultr API Token",
    severity: "HIGH",
    remediation: [
      "1. Revoke the exposed Vultr API key immediately in the Vultr Customer Portal -> Account -> API.",
      "2. Restrict API access controls to trusted CIDR IP ranges and store keys outside version control.",
      "3. Issue separate least-privilege API keys per automation workflow.",
    ].join("\n"),
  },
  {
    ruleId: CLOUD_PROVIDER_RULE_IDS.SCALEWAY_TOKEN,
    providerName: "Scaleway",
    credentialLabel: "Scaleway Secret Key / API Token",
    severity: "HIGH",
    remediation: [
      "1. Delete and regenerate the leaked Scaleway API secret key immediately in Scaleway Console -> IAM -> API Keys.",
      "2. Assign an IAM Application with minimal policy permissions rather than personal user tokens.",
      "3. Supply `SCW_SECRET_KEY` through runtime secret injection.",
    ].join("\n"),
  },
];

const DETECTOR_BY_ID: ReadonlyMap<CloudProviderRuleId, RegisteredCloudProviderDetector> = new Map(
  CLOUD_PROVIDER_DETECTORS.map((d) => [d.ruleId, d]),
);

const CLOUD_PLACEHOLDER_RE =
  /^(?:your[_-].*|placeholder.*|dummy.*|example.*|sample.*|changeme.*|replace[_-]me.*|test[_-](?:token|key|pass|secret|ak|sk).*|fake[_-].*|mock[_-].*|redacted|masked|none|null|undefined|LTAI(?:example|placeholder|0{10,}|x{10,})[a-z0-9]*|AKID(?:example|placeholder|0{12,}|x{12,})[a-z0-9]*|\$\{[^}]+\}|\$\([^)]+\)|%[A-Z0-9_]+%|\$[A-Z_][A-Z0-9_]*$|<[^>\r\n]+>|process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv)/i;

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

function isSkippableOrAllowlisted(
  raw: string,
  allowSet: ReadonlySet<string>,
  customPlaceholders: readonly string[],
): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 12) return true;
  if (allowSet.has(trimmed)) return true;
  if (CLOUD_PLACEHOLDER_RE.test(trimmed)) return true;
  if (/^(?:[xX*.-]{6,}|0{8,}|12345678\d*)$/.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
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
 * Masks a credential detected by any registered cloud provider detector.
 */
export function maskCloudProviderCredential(rawSecret: string): string {
  return maskSecretValue(rawSecret);
}

/**
 * Runs deterministic detectors across Alibaba Cloud, Tencent Cloud, Huawei Cloud,
 * Oracle Cloud (OCI), IBM Cloud, Linode, Vultr, and Scaleway credentials (#2988).
 */
export function runCloudProviderRules(
  fileChanges: readonly FileChange[],
  options: CloudProviderRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "cloudProviders",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const allowSet = new Set<string>(
    (options.allowlist ?? []).map((entry) => entry.trim()).filter(Boolean),
  );
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  const emitFinding = (
    file: FileChange,
    line: AnalyzedLine,
    ruleId: CloudProviderRuleId,
    rawSecret: string,
  ): void => {
    if (filter.isRuleDisabled(ruleId)) return;
    if (isSkippableOrAllowlisted(rawSecret, allowSet, customPlaceholders)) return;

    const dedupKey = `${file.filename}:${line.number}:${ruleId}:${rawSecret}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);

    const detector = DETECTOR_BY_ID.get(ruleId)!;
    const maskedVal = maskCloudProviderCredential(rawSecret);
    const trimmedLine = line.content.trim();
    const maskedSnippet = maskFindingText(trimmedLine.split(rawSecret).join(maskedVal));
    const description = `[${detector.ruleId}] (${detector.providerName} / CWE-798) Exposed ${detector.credentialLabel} (\`${maskedVal}\`) in \`${file.filename}\` (line ${line.number}).\n\n${detector.remediation}`;

    const standardFp = computeFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${detector.ruleId}:${maskedVal}`,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${detector.ruleId}:${maskedVal}`,
    );

    findings.push({
      type: "Secret",
      category: "secret",
      severity: detector.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic ${detector.providerName} credential detector: ${detector.ruleId}`,
      fileLocation: file.filename,
      lineStart: line.number,
      lineEnd: line.number,
      codeSnippet: maskedSnippet,
      description,
      remediation: detector.remediation,
      guidance: detector.remediation,
      cwe: "CWE-798",
      matchedSignatures: [detector.ruleId],
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
    });
  };

  for (const file of fileChanges) {
    const lines = extractLines(file);
    if (lines.length === 0) continue;

    const fileText = lines.map((l) => l.content).join("\n");
    const hasAlibabaCtx = /\b(?:alibaba|alicloud|aliyun|oss-cn-)\b/i.test(fileText);
    const hasTencentCtx = /\b(?:tencent|tencentcloud|qcloud|cos\.ap-)\b/i.test(fileText);
    const hasHuaweiCtx = /\b(?:huawei|huaweicloud|myhuaweicloud|BasicCredentials)\b/i.test(
      fileText,
    );
    const hasOciCtx =
      /\b(?:oci|oracle)\b/i.test(fileText) ||
      /ocid1\.(?:tenancy|user|compartment)\./i.test(fileText) ||
      /(?:^|\/)\.oci\/config$/i.test(file.filename.replace(/\\/g, "/"));
    const hasIbmCtx =
      /\b(?:ibmcloud|ibm_cloud|bluemix|IamAuthenticator|iam\.cloud\.ibm\.com)\b/i.test(fileText);
    const hasLinodeCtx = /\b(?:linode|api\.linode\.com)\b/i.test(fileText);
    const hasVultrCtx = /\b(?:vultr|api\.vultr\.com)\b/i.test(fileText);
    const hasScalewayCtx = /\b(?:scaleway|scw_|api\.scaleway\.com)\b/i.test(fileText);

    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;
      const text = line.content;
      const trimmed = text.trim();
      if (trimmed.startsWith("#") || trimmed.startsWith("//")) continue;

      // 1. Alibaba Cloud AccessKey pairs
      if (!filter.isRuleDisabled(CLOUD_PROVIDER_RULE_IDS.ALIBABA_ACCESS_KEY)) {
        execAll(/\b(LTAI[A-Za-z0-9]{16,24})\b/g, text, (m) => {
          emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.ALIBABA_ACCESS_KEY, m[1]!);
        });
        execAll(
          /\b(?:ALIBABA_CLOUD_ACCESS_KEY_ID|ALIBABA_CLOUD_ACCESS_KEY_SECRET|ALICLOUD_ACCESS_KEY|ALICLOUD_SECRET_KEY|ALIYUN_ACCESS_KEY_ID|ALIYUN_ACCESS_KEY_SECRET)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{14,})["']?/gi,
          text,
          (m) => {
            emitFinding(
              file,
              line,
              CLOUD_PROVIDER_RULE_IDS.ALIBABA_ACCESS_KEY,
              stripOuterQuotes(m[1]!),
            );
          },
        );
        if (hasAlibabaCtx) {
          execAll(
            /\b(?:access_key_id|access_key_secret|accessKeyId|accessKeySecret)\b["']?\s*[:=]\s*["']([^\s"'\r\n]{14,})["']/gi,
            text,
            (m) => {
              emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.ALIBABA_ACCESS_KEY, m[1]!);
            },
          );
        }
      }

      // 2. Tencent Cloud SecretId / SecretKey
      if (!filter.isRuleDisabled(CLOUD_PROVIDER_RULE_IDS.TENCENT_SECRET)) {
        execAll(/\b(AKID[A-Za-z0-9]{32,})\b/g, text, (m) => {
          emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.TENCENT_SECRET, m[1]!);
        });
        execAll(
          /\b(?:TENCENTCLOUD_SECRET_ID|TENCENTCLOUD_SECRET_KEY|TENCENT_SECRET_ID|TENCENT_SECRET_KEY|QCLOUD_SECRET_ID|QCLOUD_SECRET_KEY)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{14,})["']?/gi,
          text,
          (m) => {
            emitFinding(
              file,
              line,
              CLOUD_PROVIDER_RULE_IDS.TENCENT_SECRET,
              stripOuterQuotes(m[1]!),
            );
          },
        );
        if (hasTencentCtx) {
          execAll(
            /\b(?:secretId|secretKey|secret_id|secret_key)\b["']?\s*[:=]\s*["']([A-Za-z0-9]{20,})["']/gi,
            text,
            (m) => {
              emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.TENCENT_SECRET, m[1]!);
            },
          );
        }
      }

      // 3. Huawei Cloud AK/SK
      if (!filter.isRuleDisabled(CLOUD_PROVIDER_RULE_IDS.HUAWEI_SECRET)) {
        execAll(
          /\b(?:HUAWEICLOUD_SDK_AK|HUAWEICLOUD_SDK_SK|HUAWEI_ACCESS_KEY|HUAWEI_SECRET_KEY|OBS_ACCESS_KEY_ID|OBS_SECRET_ACCESS_KEY|HW_ACCESS_KEY|HW_SECRET_KEY)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{14,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.HUAWEI_SECRET, stripOuterQuotes(m[1]!));
          },
        );
        if (hasHuaweiCtx) {
          execAll(
            /\b(?:ak|sk|access_key|secret_key)\b["']?\s*[:=]\s*["']([A-Za-z0-9]{16,48})["']/gi,
            text,
            (m) => {
              emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.HUAWEI_SECRET, m[1]!);
            },
          );
        }
      }

      // 4. Oracle Cloud Infrastructure (OCI) API signing keys
      if (!filter.isRuleDisabled(CLOUD_PROVIDER_RULE_IDS.ORACLE_SIGNING_KEY)) {
        execAll(
          /\b(?:OCI_PRIVATE_KEY|OCI_CLI_KEY_CONTENT|OCI_SIGNING_KEY|OCI_API_KEY|OCI_PRIVATE_KEY_PASSWORD)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{14,}|-----BEGIN[^"'\r\n]+)["']?/gi,
          text,
          (m) => {
            emitFinding(
              file,
              line,
              CLOUD_PROVIDER_RULE_IDS.ORACLE_SIGNING_KEY,
              stripOuterQuotes(m[1]!),
            );
          },
        );
        if (hasOciCtx) {
          execAll(
            /(?:private_key|private_key_password)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{16,}|-----BEGIN[^"'\r\n]+)["']?/gi,
            text,
            (m) => {
              emitFinding(
                file,
                line,
                CLOUD_PROVIDER_RULE_IDS.ORACLE_SIGNING_KEY,
                stripOuterQuotes(m[1]!),
              );
            },
          );
        }
      }

      // 5. IBM Cloud API keys
      if (!filter.isRuleDisabled(CLOUD_PROVIDER_RULE_IDS.IBM_CLOUD_KEY)) {
        execAll(
          /\b(?:IBMCLOUD_API_KEY|IBM_CLOUD_API_KEY|IBM_API_KEY|IAM_API_KEY)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{20,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.IBM_CLOUD_KEY, stripOuterQuotes(m[1]!));
          },
        );
        if (hasIbmCtx) {
          execAll(
            /\b(?:apikey|api_key|iam_apikey)\b["']?\s*[:=]\s*["']([A-Za-z0-9_-]{24,})["']/gi,
            text,
            (m) => {
              emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.IBM_CLOUD_KEY, m[1]!);
            },
          );
        }
      }

      // 6. Linode tokens
      if (!filter.isRuleDisabled(CLOUD_PROVIDER_RULE_IDS.LINODE_TOKEN)) {
        execAll(
          /\b(?:LINODE_TOKEN|LINODE_API_TOKEN|LINODE_CLI_TOKEN|LINODE_PAT)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{20,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.LINODE_TOKEN, stripOuterQuotes(m[1]!));
          },
        );
        if (hasLinodeCtx) {
          execAll(/\bBearer\s+([a-f0-9]{48,64})\b/gi, text, (m) => {
            emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.LINODE_TOKEN, m[1]!);
          });
          execAll(/\btoken\b["']?\s*[:=]\s*["']([a-f0-9]{48,64})["']/gi, text, (m) => {
            emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.LINODE_TOKEN, m[1]!);
          });
        }
      }

      // 7. Vultr API tokens
      if (!filter.isRuleDisabled(CLOUD_PROVIDER_RULE_IDS.VULTR_TOKEN)) {
        execAll(
          /\b(?:VULTR_API_KEY|VULTR_TOKEN|VULTR_PAT)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{20,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.VULTR_TOKEN, stripOuterQuotes(m[1]!));
          },
        );
        if (hasVultrCtx) {
          execAll(/\bBearer\s+([A-Z0-9]{32,44})\b/g, text, (m) => {
            emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.VULTR_TOKEN, m[1]!);
          });
          execAll(/\b(?:apiKey|api_key)\b["']?\s*[:=]\s*["']([A-Z0-9]{32,44})["']/gi, text, (m) => {
            emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.VULTR_TOKEN, m[1]!);
          });
        }
      }

      // 8. Scaleway secret tokens
      if (!filter.isRuleDisabled(CLOUD_PROVIDER_RULE_IDS.SCALEWAY_TOKEN)) {
        execAll(
          /\b(?:SCW_SECRET_KEY|SCALEWAY_SECRET_KEY|SCW_API_KEY|SCW_TOKEN|SCALEWAY_TOKEN)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{20,})["']?/gi,
          text,
          (m) => {
            emitFinding(
              file,
              line,
              CLOUD_PROVIDER_RULE_IDS.SCALEWAY_TOKEN,
              stripOuterQuotes(m[1]!),
            );
          },
        );
        if (hasScalewayCtx) {
          execAll(
            /["']?X-Auth-Token["']?\s*[:=]\s*["']([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[^\s"'\r\n]{20,})["']/gi,
            text,
            (m) => {
              emitFinding(file, line, CLOUD_PROVIDER_RULE_IDS.SCALEWAY_TOKEN, m[1]!);
            },
          );
        }
      }
    }
  }

  return findings;
}
