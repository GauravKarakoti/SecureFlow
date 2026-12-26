/**
 * Deterministic Apple .p8, Google OAuth Client Secret JSON & Firebase Admin SDK Rules (#3068)
 *
 * Detects sensitive credential files by structure and ecosystem context:
 *  1. Apple `.p8` PKCS#8 private keys for App Store Connect & APNs (`SEC_APPLE_P8_PRIVATE_KEY` -> `CRITICAL`)
 *  2. Google OAuth 2.0 `client_secret` JSON files (`SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE` -> `HIGH`)
 *  3. Firebase Admin SDK / GCP Service Account JSON files (`SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT` -> `CRITICAL`)
 *
 * Safeguards:
 *  - Detects Google OAuth and Firebase Admin SDK files by JSON structure regardless of filename.
 *  - Explicitly ignores public Firebase client SDK configs (`apiKey`/`authDomain`/`appId`)
 *    and `google-services.json` mobile configs.
 *  - Handles malformed JSON, binary blobs, and truncated/empty `.p8` files cleanly without crashing.
 *  - Reports the exact file kind and provider revocation URL in every finding, and masks key material.
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText, REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const CREDENTIAL_FILE_RULE_IDS = {
  APPLE_P8_PRIVATE_KEY: "SEC_APPLE_P8_PRIVATE_KEY",
  GOOGLE_OAUTH_CLIENT_SECRET_FILE: "SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE",
  FIREBASE_ADMIN_SERVICE_ACCOUNT: "SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT",
} as const;

export type CredentialFileRuleId =
  (typeof CREDENTIAL_FILE_RULE_IDS)[keyof typeof CREDENTIAL_FILE_RULE_IDS];

export interface CredentialFileRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

export const CREDENTIAL_FILE_REVOCATION_URLS = {
  APPLE_APP_STORE_CONNECT: "https://appstoreconnect.apple.com/access/integrations/api",
  APPLE_APNS: "https://developer.apple.com/account/resources/authkeys/list",
  GOOGLE_OAUTH_CLIENT: "https://console.cloud.google.com/apis/credentials",
  FIREBASE_ADMIN_SDK:
    "https://console.firebase.google.com/project/_/settings/serviceaccounts/adminsdk",
} as const;

const MAX_CREDENTIAL_FILE_BYTES = 512 * 1024; // 512 KB cap for structural JSON / PEM inspection

const PLACEHOLDER_RE =
  /^(?:your[_-][A-Za-z0-9_-]*|placeholder[A-Za-z0-9_-]*|dummy[A-Za-z0-9_-]*|example[A-Za-z0-9_-]*|sample[A-Za-z0-9_-]*|changeme[A-Za-z0-9_-]*|replace[_-]me[A-Za-z0-9_-]*|test[_-](?:key|secret|token)[A-Za-z0-9_-]*|redacted|masked|none|null|undefined|\$\{[^}]+\}|<[^>\r\n]+>)$/i;

const PEM_PKCS8_BODY_RE = /^[A-Za-z0-9+/=\s]{32,}$/;
const APNS_CONTEXT_RE =
  /\b(?:apns|aps|push[_-]?key|push[_-]?notification|apple\.push|api\.push\.apple\.com|sandbox\.push\.apple\.com)\b/i;
const APP_STORE_CONNECT_CONTEXT_RE =
  /\b(?:appstoreconnect|app[_-]?store[_-]?connect|asc[_-]?key|issuer[_-]?id|fastlane|notarytool|altool|itunesconnect|AuthKey_[A-Z0-9]{8,12})\b/i;

function extractFileContent(file: FileChange): string | null {
  if (typeof file.content === "string" && file.content.length > 0) {
    return file.content.replace(/\r\n/g, "\n");
  }
  const patch = file.patch ?? "";
  if (!patch.trim()) return null;

  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines
          .filter((l) => l.kind === "added")
          .map((l) => l.content)
          .join("\n");
      }
    } catch {
      // Fallback below
    }
  }
  return patch.replace(/\r\n/g, "\n");
}

function isExampleOrTemplatePath(filename: string): boolean {
  const lower = filename.trim().toLowerCase();
  return (
    lower.includes(".example") ||
    lower.includes(".sample") ||
    lower.includes(".template") ||
    lower.endsWith(".dummy")
  );
}

function isSkippableSecret(raw: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 10) return true;
  if (PLACEHOLDER_RE.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

function detectAppleP8Context(
  filename: string,
  allFilesText: string,
): { matched: boolean; fileKind: string; revocationUrl: string } {
  const lowerName = filename.toLowerCase();
  const base = path.posix.basename(filename.replace(/\\/g, "/"));

  if (APNS_CONTEXT_RE.test(lowerName) || APNS_CONTEXT_RE.test(allFilesText)) {
    return {
      matched: true,
      fileKind: "Apple APNs .p8 Push Notification Private Key",
      revocationUrl: CREDENTIAL_FILE_REVOCATION_URLS.APPLE_APNS,
    };
  }
  if (
    APP_STORE_CONNECT_CONTEXT_RE.test(filename) ||
    APP_STORE_CONNECT_CONTEXT_RE.test(allFilesText) ||
    /^AuthKey_[A-Z0-9]{8,12}\.p8$/i.test(base)
  ) {
    return {
      matched: true,
      fileKind: "Apple App Store Connect API .p8 Private Key",
      revocationUrl: CREDENTIAL_FILE_REVOCATION_URLS.APPLE_APP_STORE_CONNECT,
    };
  }
  return {
    matched: true,
    fileKind: "Apple .p8 Authentication Private Key",
    revocationUrl: CREDENTIAL_FILE_REVOCATION_URLS.APPLE_APNS,
  };
}

function inspectAppleP8File(
  file: FileChange,
  text: string,
  allFilesText: string,
  customPlaceholders: readonly string[],
): {
  fileKind: string;
  revocationUrl: string;
  lineStart: number;
  lineEnd: number;
  maskedSnippet: string;
  fpKey: string;
} | null {
  const lower = file.filename.trim().toLowerCase();
  if (!lower.endsWith(".p8")) return null;
  if (isExampleOrTemplatePath(lower)) return null;

  const beginIdx = text.indexOf("-----BEGIN PRIVATE KEY-----");
  const endIdx = text.indexOf("-----END PRIVATE KEY-----");
  if (beginIdx < 0 || endIdx <= beginIdx) {
    // Malformed or empty .p8 file — do not crash and do not flag garbage without valid PKCS#8 bounds
    return null;
  }

  const keyBody = text.slice(beginIdx + "-----BEGIN PRIVATE KEY-----".length, endIdx).trim();
  if (
    !keyBody ||
    !PEM_PKCS8_BODY_RE.test(keyBody) ||
    isPlaceholder(keyBody, [...customPlaceholders])
  ) {
    return null;
  }

  const lines = text.split("\n");
  const startLine = Math.max(
    1,
    lines.findIndex((l) => l.includes("-----BEGIN PRIVATE KEY-----")) + 1,
  );
  const endLine = Math.max(
    startLine,
    lines.findIndex((l) => l.includes("-----END PRIVATE KEY-----")) + 1,
  );

  const ctx = detectAppleP8Context(file.filename, allFilesText);
  return {
    fileKind: ctx.fileKind,
    revocationUrl: ctx.revocationUrl,
    lineStart: startLine,
    lineEnd: endLine,
    maskedSnippet: `-----BEGIN PRIVATE KEY-----\n${REDACTION_PLACEHOLDER}\n-----END PRIVATE KEY-----`,
    fpKey: `${ctx.fileKind}:${maskSecretValue(keyBody.replace(/\s+/g, ""))}`,
  };
}

function asPlainObject(val: unknown): Record<string, unknown> | null {
  if (val && typeof val === "object" && !Array.isArray(val)) {
    return val as Record<string, unknown>;
  }
  return null;
}

function isPublicFirebaseClientConfigObject(obj: Record<string, unknown>): boolean {
  // Web firebaseConfig object or google-services.json structure
  if ("project_info" in obj && Array.isArray(obj.client)) {
    return true;
  }
  const hasPublicClientFields =
    typeof obj.apiKey === "string" &&
    (typeof obj.authDomain === "string" ||
      typeof obj.appId === "string" ||
      typeof obj.messagingSenderId === "string" ||
      typeof obj.projectId === "string");
  const hasNoServiceAccountPrivateKey =
    obj.type !== "service_account" && typeof obj.private_key !== "string";
  return hasPublicClientFields && hasNoServiceAccountPrivateKey;
}

function findJsonKeyLine(rawText: string, keyName: string): number {
  const lines = rawText.split("\n");
  const idx = lines.findIndex((l) => l.includes(`"${keyName}"`));
  return idx >= 0 ? idx + 1 : 1;
}

function inspectGoogleClientSecretJson(
  file: FileChange,
  rawText: string,
  parsed: Record<string, unknown>,
  customPlaceholders: readonly string[],
): {
  fileKind: string;
  revocationUrl: string;
  lineStart: number;
  maskedSnippet: string;
  maskedSecret: string;
  clientId?: string;
} | null {
  const installed = asPlainObject(parsed.installed);
  const web = asPlainObject(parsed.web);
  const variant = web ? "web" : installed ? "installed" : null;
  const block = web ?? installed;
  if (!variant || !block) return null;

  const clientSecret = typeof block.client_secret === "string" ? block.client_secret.trim() : "";
  const clientId = typeof block.client_id === "string" ? block.client_id.trim() : "";
  if (!clientSecret || isSkippableSecret(clientSecret, customPlaceholders)) {
    return null;
  }

  // Verify Google OAuth JSON indicators by structure or filename
  const authUri = typeof block.auth_uri === "string" ? block.auth_uri : "";
  const tokenUri = typeof block.token_uri === "string" ? block.token_uri : "";
  const isGoogleOAuthStructure =
    clientId.endsWith(".apps.googleusercontent.com") ||
    authUri.includes("accounts.google.com") ||
    tokenUri.includes("oauth2.googleapis.com") ||
    tokenUri.includes("accounts.google.com/o/oauth2/token") ||
    file.filename.toLowerCase().includes("client_secret");

  if (!isGoogleOAuthStructure) return null;

  const maskedSecret = maskSecretValue(clientSecret);
  const lineStart = findJsonKeyLine(rawText, "client_secret");
  const snippetLine = rawText.split("\n")[lineStart - 1] ?? `"client_secret": "${clientSecret}"`;
  const maskedSnippet = maskFindingText(snippetLine.trim().split(clientSecret).join(maskedSecret));

  return {
    fileKind: `Google OAuth 2.0 Client Secret JSON (${variant})`,
    revocationUrl: CREDENTIAL_FILE_REVOCATION_URLS.GOOGLE_OAUTH_CLIENT,
    lineStart,
    maskedSnippet,
    maskedSecret,
    ...(clientId ? { clientId } : {}),
  };
}

function inspectFirebaseAdminServiceAccountJson(
  rawText: string,
  parsed: Record<string, unknown>,
  customPlaceholders: readonly string[],
): {
  fileKind: string;
  revocationUrl: string;
  lineStart: number;
  maskedSnippet: string;
  maskedKeyId: string;
  projectId: string;
} | null {
  if (isPublicFirebaseClientConfigObject(parsed)) return null;
  if (parsed.type !== "service_account") return null;

  const privateKey = typeof parsed.private_key === "string" ? parsed.private_key.trim() : "";
  const privateKeyId =
    typeof parsed.private_key_id === "string" ? parsed.private_key_id.trim() : "";
  const clientEmail = typeof parsed.client_email === "string" ? parsed.client_email.trim() : "";
  const projectId = typeof parsed.project_id === "string" ? parsed.project_id.trim() : "unknown";

  if (
    !privateKey ||
    !privateKey.includes("-----BEGIN") ||
    !privateKey.includes("PRIVATE KEY-----")
  ) {
    return null;
  }
  if (!clientEmail && !privateKeyId) return null;
  if (isPlaceholder(privateKey, [...customPlaceholders])) return null;

  const isFirebaseAdmin =
    clientEmail.toLowerCase().includes("firebase-adminsdk") ||
    rawText.toLowerCase().includes("firebase-adminsdk");

  const fileKind = isFirebaseAdmin
    ? "Firebase Admin SDK Service Account JSON"
    : "Google Cloud Service Account Credential JSON";

  const maskedKeyId = privateKeyId ? maskSecretValue(privateKeyId) : REDACTION_PLACEHOLDER;
  const lineStart = findJsonKeyLine(rawText, "private_key");

  return {
    fileKind,
    revocationUrl: CREDENTIAL_FILE_REVOCATION_URLS.FIREBASE_ADMIN_SDK,
    lineStart,
    maskedSnippet: `"private_key": "-----BEGIN PRIVATE KEY [MASKED]-----"`,
    maskedKeyId,
    projectId,
  };
}

/**
 * Runs structural detectors for Apple `.p8` App Store Connect / APNs private keys,
 * Google OAuth `client_secret` JSON files, and Firebase Admin SDK service account JSONs (#3068).
 */
export function runCredentialFileRules(
  fileChanges: readonly FileChange[],
  options: CredentialFileRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "credentialFiles",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  const allFilesText = fileChanges
    .map((f) => `${f.filename}\n${typeof f.content === "string" ? f.content : (f.patch ?? "")}`)
    .join("\n")
    .slice(0, 64_000);

  const pushFinding = (params: {
    file: FileChange;
    ruleId: CredentialFileRuleId;
    severity: Severity;
    fileKind: string;
    revocationUrl: string;
    lineStart: number;
    lineEnd: number;
    maskedSnippet: string;
    detail: string;
    remediation: string;
    fpKey: string;
  }): void => {
    if (filter.isRuleDisabled(params.ruleId)) return;
    const dedupKey = `${params.file.filename}:${params.ruleId}:${params.fpKey}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);

    const standardFp = computeFingerprint(
      repositoryId,
      params.file.filename,
      "Secret",
      `${params.ruleId}:${params.fpKey}`,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      params.file.filename,
      "Secret",
      `${params.ruleId}:${params.fpKey}`,
    );

    const description = `[${params.ruleId}] (${params.fileKind} / CWE-798) ${params.detail} Revoke immediately at ${params.revocationUrl}.\n\n${params.remediation}`;

    findings.push({
      type: "Secret",
      category: "secret",
      severity: params.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic credential file structure rule: ${params.ruleId}`,
      fileLocation: params.file.filename,
      lineStart: params.lineStart,
      lineEnd: params.lineEnd,
      codeSnippet: params.maskedSnippet,
      description,
      remediation: params.remediation,
      guidance: params.remediation,
      cwe: "CWE-798",
      matchedSignatures: [params.ruleId],
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
    });
  };

  for (const file of fileChanges) {
    const rawText = extractFileContent(file);
    if (!rawText) continue;
    if (Buffer.byteLength(rawText, "utf8") > MAX_CREDENTIAL_FILE_BYTES) continue;
    if (rawText.includes("\u0000")) continue;

    // 1. Apple .p8 Private Keys (App Store Connect & APNs)
    if (!filter.isRuleDisabled(CREDENTIAL_FILE_RULE_IDS.APPLE_P8_PRIVATE_KEY)) {
      const appleMatch = inspectAppleP8File(file, rawText, allFilesText, customPlaceholders);
      if (appleMatch) {
        pushFinding({
          file,
          ruleId: CREDENTIAL_FILE_RULE_IDS.APPLE_P8_PRIVATE_KEY,
          severity: "CRITICAL",
          fileKind: appleMatch.fileKind,
          revocationUrl: appleMatch.revocationUrl,
          lineStart: appleMatch.lineStart,
          lineEnd: appleMatch.lineEnd,
          maskedSnippet: appleMatch.maskedSnippet,
          detail: `Detected ${appleMatch.fileKind} in \`${file.filename}\`, granting push notification (APNs) or App Store Connect publishing access.`,
          remediation: [
            `1. Revoke the compromised ${appleMatch.fileKind} immediately at: ${appleMatch.revocationUrl}`,
            "2. Remove the `.p8` file from Git history (`git rm --cached *.p8` + secret history rewrite), add `*.p8` to `.gitignore`, and load keys solely via encrypted CI/CD secrets.",
          ].join("\n"),
          fpKey: appleMatch.fpKey,
        });
      }
    }

    // 2 & 3. Structural JSON Credential Inspection (Google OAuth & Firebase Admin SDK)
    const trimmed = rawText.trim();
    if (!trimmed.startsWith("{")) continue;
    if (isExampleOrTemplatePath(file.filename)) continue;

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(trimmed);
    } catch {
      // Malformed JSON — skip cleanly without crashing
      continue;
    }

    const parsedObj = asPlainObject(parsedJson);
    if (!parsedObj) continue;

    if (!filter.isRuleDisabled(CREDENTIAL_FILE_RULE_IDS.GOOGLE_OAUTH_CLIENT_SECRET_FILE)) {
      const oauthMatch = inspectGoogleClientSecretJson(
        file,
        rawText,
        parsedObj,
        customPlaceholders,
      );
      if (oauthMatch) {
        pushFinding({
          file,
          ruleId: CREDENTIAL_FILE_RULE_IDS.GOOGLE_OAUTH_CLIENT_SECRET_FILE,
          severity: "HIGH",
          fileKind: oauthMatch.fileKind,
          revocationUrl: oauthMatch.revocationUrl,
          lineStart: oauthMatch.lineStart,
          lineEnd: oauthMatch.lineStart,
          maskedSnippet: oauthMatch.maskedSnippet,
          detail: `Detected ${oauthMatch.fileKind} (\`${oauthMatch.maskedSecret}\`) in \`${file.filename}\`.`,
          remediation: [
            `1. Reset or delete the compromised OAuth 2.0 Client Secret immediately in Google Cloud Console: ${oauthMatch.revocationUrl}`,
            "2. Remove `client_secret*.json` from version control, add `client_secret*.json` to `.gitignore`, and inject `GOOGLE_CLIENT_SECRET` via a secret manager.",
          ].join("\n"),
          fpKey: `${oauthMatch.fileKind}:${oauthMatch.maskedSecret}`,
        });
      }
    }

    if (!filter.isRuleDisabled(CREDENTIAL_FILE_RULE_IDS.FIREBASE_ADMIN_SERVICE_ACCOUNT)) {
      const firebaseMatch = inspectFirebaseAdminServiceAccountJson(
        rawText,
        parsedObj,
        customPlaceholders,
      );
      if (firebaseMatch) {
        pushFinding({
          file,
          ruleId: CREDENTIAL_FILE_RULE_IDS.FIREBASE_ADMIN_SERVICE_ACCOUNT,
          severity: "CRITICAL",
          fileKind: firebaseMatch.fileKind,
          revocationUrl: firebaseMatch.revocationUrl,
          lineStart: firebaseMatch.lineStart,
          lineEnd: firebaseMatch.lineStart,
          maskedSnippet: firebaseMatch.maskedSnippet,
          detail: `Detected ${firebaseMatch.fileKind} for project \`${firebaseMatch.projectId}\` (key ID \`${firebaseMatch.maskedKeyId}\`) in \`${file.filename}\`, granting full backend admin access.`,
          remediation: [
            `1. Revoke and delete the leaked service account key immediately in Firebase / Google Cloud IAM: ${firebaseMatch.revocationUrl}`,
            "2. Remove the service account JSON from source control, switch to Workload Identity / Application Default Credentials (`ADC`) where possible, and store JSON credentials strictly in a secret manager.",
          ].join("\n"),
          fpKey: `${firebaseMatch.fileKind}:${firebaseMatch.projectId}:${firebaseMatch.maskedKeyId}`,
        });
      }
    }
  }

  return findings;
}
