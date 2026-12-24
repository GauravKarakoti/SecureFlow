/**
 * Deterministic Docker & Kubernetes Registry Auth Config Rules (#3061)
 *
 * Parses Docker `config.json` and Kubernetes `.dockerconfigjson` structures
 * (both standalone JSON files and base64/stringData `.dockerconfigjson` fields
 * inside Kubernetes Secret manifests), decodes `auths` entries, and flags
 * embedded base64 `username:password` pairs or inline tokens:
 *  - Rule `SEC_DOCKER_REGISTRY_AUTH_CONFIG` (CWE-522, CRITICAL)
 *
 * Privacy & False-Positive Controls:
 *  - Reports the registry host in every finding and masks the decoded credential
 *    and raw base64 `auth` string (never writes the decoded password to findings
 *    or logs).
 *  - Ignores files that only configure credential helpers (`credsStore`, `credHelpers`)
 *    or empty `auths` objects without embedded credentials.
 *  - Safely ignores malformed JSON/YAML/base64 and empty files without crashing.
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { createRuleDisableFilter } from "./disable-resolver";

export const DOCKER_AUTH_RULE_IDS = {
  REGISTRY_AUTH_CONFIG: "SEC_DOCKER_REGISTRY_AUTH_CONFIG",
} as const;

export type DockerAuthRuleId = (typeof DOCKER_AUTH_RULE_IDS)[keyof typeof DOCKER_AUTH_RULE_IDS];

export interface DockerAuthRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

export interface DecodedRegistryAuthEntry {
  registryHost: string;
  username?: string;
  maskedCredential: string;
  kind: "base64-auth" | "inline-password" | "registry-token";
}

const MAX_CONFIG_BYTES = 1024 * 1024; // 1 MiB

const DOCKERCONFIG_KEY_RE =
  /(?:^|[ \t])["']?\.dockerconfigjson["']?[ \t]*:[ \t]*["']?([A-Za-z0-9+/=]{16,})["']?/;

const YAML_SINGLELINE_STRINGDATA_RE =
  /(?:^|[ \t])["']?\.dockerconfigjson["']?[ \t]*:[ \t]*'(\{[^\r\n']{6,}\})'/;

function extractRawText(file: FileChange): string | null {
  if (typeof file.content === "string" && file.content.length > 0) {
    if (file.content.includes("\u0000")) return null;
    return file.content;
  }

  const patch = file.patch ?? "";
  if (!patch.trim() || patch.includes("\u0000")) return null;

  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines
          .filter((l) => l.kind === "added" || l.kind === "context")
          .map((l) => l.content)
          .join("\n");
      }
    } catch {
      // Fall through to raw reconstruction
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => (line.startsWith("+") && !line.startsWith("+++") ? line.slice(1) : line))
    .join("\n");
}

function isIgnorableCredentialValue(value: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  if (/^\$\{[A-Za-z0-9_.:-]+\}$/.test(trimmed)) return true;
  if (/^<[A-Za-z0-9_.: -]+>$/.test(trimmed)) return true;
  if (/^(?:\*{3,}|REDACTED|MASKED|\[REDACTED\])$/i.test(trimmed)) return true;
  return false;
}

function maskUsername(username: string): string {
  if (!username) return "[REDACTED]";
  if (username.length <= 2) return `${username[0]}*`;
  return `${username.slice(0, 2)}***${username.slice(-1)}`;
}

function tryDecodeBase64Utf8(encoded: string): string | null {
  const compact = encoded.replace(/[\r\n\t ]+/g, "");
  if (!compact || compact.length % 4 === 1 || !/^[A-Za-z0-9+/=]+$/.test(compact)) {
    return null;
  }
  try {
    const buf = Buffer.from(compact, "base64");
    if (buf.length === 0 || buf.includes(0)) return null;
    const decoded = buf.toString("utf8");
    // Reject binary garbage that fails UTF-8 round-trip
    if (decoded.includes("\ufffd")) return null;
    return decoded;
  } catch {
    return null;
  }
}

function inspectAuthsObject(
  auths: Record<string, unknown>,
  customPlaceholders: readonly string[],
): DecodedRegistryAuthEntry[] {
  const results: DecodedRegistryAuthEntry[] = [];

  for (const [registryHost, rawEntry] of Object.entries(auths)) {
    if (
      !registryHost.trim() ||
      !rawEntry ||
      typeof rawEntry !== "object" ||
      Array.isArray(rawEntry)
    ) {
      continue;
    }

    const entry = rawEntry as Record<string, unknown>;
    const rawAuth = typeof entry.auth === "string" ? entry.auth.trim() : "";
    const rawPassword = typeof entry.password === "string" ? entry.password.trim() : "";
    const rawUsername = typeof entry.username === "string" ? entry.username.trim() : "";
    const rawToken =
      typeof entry.identitytoken === "string"
        ? entry.identitytoken.trim()
        : typeof entry.registrytoken === "string"
          ? entry.registrytoken.trim()
          : "";

    if (rawAuth && !isIgnorableCredentialValue(rawAuth, customPlaceholders)) {
      const decoded = tryDecodeBase64Utf8(rawAuth);
      if (decoded !== null) {
        const colonIdx = decoded.indexOf(":");
        if (colonIdx > 0) {
          const decodedUser = decoded.slice(0, colonIdx);
          const decodedPass = decoded.slice(colonIdx + 1);
          if (decodedPass && !isIgnorableCredentialValue(decodedPass, customPlaceholders)) {
            results.push({
              registryHost,
              username: decodedUser,
              maskedCredential: `${maskUsername(decodedUser)}:${maskSecretValue(decodedPass)}`,
              kind: "base64-auth",
            });
            continue;
          }
        }
      }
    }

    if (rawPassword && !isIgnorableCredentialValue(rawPassword, customPlaceholders)) {
      results.push({
        registryHost,
        username: rawUsername || undefined,
        maskedCredential: `${rawUsername ? `${maskUsername(rawUsername)}:` : ""}${maskSecretValue(rawPassword)}`,
        kind: "inline-password",
      });
      continue;
    }

    if (rawToken && !isIgnorableCredentialValue(rawToken, customPlaceholders)) {
      results.push({
        registryHost,
        username: rawUsername || undefined,
        maskedCredential: maskSecretValue(rawToken),
        kind: "registry-token",
      });
    }
  }

  return results;
}

function isDockerConfigStructure(obj: Record<string, unknown>, filename: string): boolean {
  const lowerBase = path.posix.basename(filename.replace(/\\/g, "/")).toLowerCase();
  const hasDockerFilename =
    lowerBase === ".dockerconfigjson" ||
    lowerBase.endsWith(".dockerconfigjson") ||
    /(?:^|\/)\.docker\/config\.json$/i.test(filename.replace(/\\/g, "/"));

  if (!obj.auths || typeof obj.auths !== "object" || Array.isArray(obj.auths)) {
    return false;
  }

  if (hasDockerFilename) return true;

  // Extension/path-agnostic detection: require Docker config sibling markers OR valid auth entry shape
  if (
    "credsStore" in obj ||
    "credHelpers" in obj ||
    "HttpHeaders" in obj ||
    "psFormat" in obj ||
    "stackOrchestrator" in obj
  ) {
    return true;
  }

  for (const val of Object.values(obj.auths as Record<string, unknown>)) {
    if (val && typeof val === "object" && !Array.isArray(val)) {
      const rec = val as Record<string, unknown>;
      if (
        typeof rec.auth === "string" ||
        typeof rec.identitytoken === "string" ||
        typeof rec.registrytoken === "string"
      ) {
        return true;
      }
    }
  }

  return false;
}

function extractDockerConfigObjects(
  filename: string,
  rawText: string,
): Array<{ configObj: Record<string, unknown>; lineNumber: number }> {
  const out: Array<{ configObj: Record<string, unknown>; lineNumber: number }> = [];
  if (Buffer.byteLength(rawText, "utf8") > MAX_CONFIG_BYTES) {
    return out;
  }

  const trimmed = rawText.trim();
  if (!trimmed) return out;

  // 1. Direct JSON file (Docker config.json, .dockerconfigjson, or Kubernetes Secret JSON)
  if (trimmed.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return out;
      }
      const obj = parsed as Record<string, unknown>;

      if (isDockerConfigStructure(obj, filename)) {
        out.push({ configObj: obj, lineNumber: 1 });
        return out;
      }

      // Kubernetes Secret JSON wrapping `.dockerconfigjson` in `data` or `stringData`
      const k8sData =
        obj.data && typeof obj.data === "object" && !Array.isArray(obj.data)
          ? (obj.data as Record<string, unknown>)
          : null;
      const k8sStringData =
        obj.stringData && typeof obj.stringData === "object" && !Array.isArray(obj.stringData)
          ? (obj.stringData as Record<string, unknown>)
          : null;

      if (k8sData && typeof k8sData[".dockerconfigjson"] === "string") {
        const decodedJson = tryDecodeBase64Utf8(k8sData[".dockerconfigjson"]);
        if (decodedJson) {
          try {
            const inner: unknown = JSON.parse(decodedJson);
            if (inner && typeof inner === "object" && !Array.isArray(inner)) {
              const innerObj = inner as Record<string, unknown>;
              if (
                innerObj.auths &&
                typeof innerObj.auths === "object" &&
                !Array.isArray(innerObj.auths)
              ) {
                out.push({ configObj: innerObj, lineNumber: 1 });
              }
            }
          } catch {
            // Malformed inner JSON -> ignore safely
          }
        }
      }

      if (k8sStringData && typeof k8sStringData[".dockerconfigjson"] === "string") {
        try {
          const inner: unknown = JSON.parse(k8sStringData[".dockerconfigjson"]);
          if (inner && typeof inner === "object" && !Array.isArray(inner)) {
            const innerObj = inner as Record<string, unknown>;
            if (
              innerObj.auths &&
              typeof innerObj.auths === "object" &&
              !Array.isArray(innerObj.auths)
            ) {
              out.push({ configObj: innerObj, lineNumber: 1 });
            }
          }
        } catch {
          // Malformed inner JSON -> ignore safely
        }
      }

      return out;
    } catch {
      // Malformed JSON -> skip cleanly without crashing
      return out;
    }
  }

  // 2. Kubernetes YAML Secret containing `.dockerconfigjson`
  if (rawText.includes(".dockerconfigjson")) {
    const lines = rawText.replace(/\r\n/g, "\n").split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      if (!line.includes(".dockerconfigjson")) continue;

      const singleLineStrMatch = YAML_SINGLELINE_STRINGDATA_RE.exec(line);
      if (singleLineStrMatch) {
        try {
          const inner: unknown = JSON.parse(singleLineStrMatch[1]!);
          if (inner && typeof inner === "object" && !Array.isArray(inner)) {
            const innerObj = inner as Record<string, unknown>;
            if (
              innerObj.auths &&
              typeof innerObj.auths === "object" &&
              !Array.isArray(innerObj.auths)
            ) {
              out.push({ configObj: innerObj, lineNumber: i + 1 });
            }
          }
        } catch {
          // Ignore malformed inline JSON
        }
        continue;
      }

      const b64Match = DOCKERCONFIG_KEY_RE.exec(line);
      if (b64Match) {
        const decodedJson = tryDecodeBase64Utf8(b64Match[1]!);
        if (decodedJson) {
          try {
            const inner: unknown = JSON.parse(decodedJson);
            if (inner && typeof inner === "object" && !Array.isArray(inner)) {
              const innerObj = inner as Record<string, unknown>;
              if (
                innerObj.auths &&
                typeof innerObj.auths === "object" &&
                !Array.isArray(innerObj.auths)
              ) {
                out.push({ configObj: innerObj, lineNumber: i + 1 });
              }
            }
          } catch {
            // Malformed decoded JSON
          }
        }
        continue;
      }

      // Multi-line YAML block scalar (`|.dockerconfigjson: |` or `|-`)
      if (/[ \t]*["']?\.dockerconfigjson["']?[ \t]*:[ \t]*\|[-+]?[ \t]*$/.test(line)) {
        const blockLines: string[] = [];
        let baseIndent = -1;
        for (let j = i + 1; j < Math.min(lines.length, i + 200); j++) {
          const next = lines[j]!;
          if (!next.trim()) {
            blockLines.push("");
            continue;
          }
          const indentMatch = /^( +)/.exec(next);
          const indent = indentMatch ? indentMatch[1]!.length : 0;
          if (baseIndent < 0) baseIndent = indent;
          if (indent < baseIndent || baseIndent === 0) break;
          blockLines.push(next.slice(baseIndent));
        }
        const blockText = blockLines.join("\n").trim();
        if (blockText.startsWith("{")) {
          try {
            const inner: unknown = JSON.parse(blockText);
            if (inner && typeof inner === "object" && !Array.isArray(inner)) {
              const innerObj = inner as Record<string, unknown>;
              if (
                innerObj.auths &&
                typeof innerObj.auths === "object" &&
                !Array.isArray(innerObj.auths)
              ) {
                out.push({ configObj: innerObj, lineNumber: i + 1 });
              }
            }
          } catch {
            // Ignore malformed YAML block JSON
          }
        } else if (blockText) {
          const decodedJson = tryDecodeBase64Utf8(blockText);
          if (decodedJson) {
            try {
              const inner: unknown = JSON.parse(decodedJson);
              if (inner && typeof inner === "object" && !Array.isArray(inner)) {
                const innerObj = inner as Record<string, unknown>;
                if (
                  innerObj.auths &&
                  typeof innerObj.auths === "object" &&
                  !Array.isArray(innerObj.auths)
                ) {
                  out.push({ configObj: innerObj, lineNumber: i + 1 });
                }
              }
            } catch {
              // Ignore malformed YAML block base64 JSON
            }
          }
        }
      }
    }
  }

  return out;
}

function findRegistryLineNumber(
  rawText: string,
  registryHost: string,
  fallbackLine: number,
): number {
  const lines = rawText.replace(/\r\n/g, "\n").split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (lines[i]!.includes(`"${registryHost}"`)) {
      return i + 1;
    }
  }
  return fallbackLine;
}

/**
 * Parses Docker `config.json` and Kubernetes `.dockerconfigjson` structures
 * and flags `auths` entries carrying embedded base64/inline credentials while
 * ignoring helper-only configs (`credsStore`, `credHelpers`) (#3061).
 */
export function runDockerAuthConfigRules(
  fileChanges: readonly FileChange[],
  options: DockerAuthRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "dockerAuth",
  );
  if (filter.familyDisabled || filter.isRuleDisabled(DOCKER_AUTH_RULE_IDS.REGISTRY_AUTH_CONFIG)) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    const rawText = extractRawText(file);
    if (!rawText) continue;

    const extractedConfigs = extractDockerConfigObjects(file.filename, rawText);
    for (const { configObj, lineNumber } of extractedConfigs) {
      const auths = configObj.auths;
      if (!auths || typeof auths !== "object" || Array.isArray(auths)) continue;

      const entries = inspectAuthsObject(auths as Record<string, unknown>, customPlaceholders);
      for (const entry of entries) {
        const dedupKey = `${file.filename}:${entry.registryHost}`;
        if (seenKeys.has(dedupKey)) continue;
        seenKeys.add(dedupKey);

        const targetLine = findRegistryLineNumber(rawText, entry.registryHost, lineNumber);
        const safeSnippet = `auths["${entry.registryHost}"] auth="${entry.maskedCredential}"`;
        const remediation = [
          `1. Remove committed Docker/Kubernetes registry credentials from \`${file.filename}\` (\`git rm --cached ${file.filename}\`) and scrub Git history if credentials were exposed.`,
          `2. Rotate the registry password/token for \`${entry.registryHost}\` immediately.`,
          `3. Switch to a secretless credential helper (\`credsStore\` / \`credHelpers\`, e.g., \`ecr-login\`, \`gcloud\`, or \`osxkeychain\`) locally and inject Kubernetes image pull secrets from a vault at deploy time.`,
        ].join("\n");

        const sigInput = `${DOCKER_AUTH_RULE_IDS.REGISTRY_AUTH_CONFIG}:${entry.registryHost}:${entry.maskedCredential}`;

        findings.push({
          type: "Secret",
          category: "supply-chain",
          severity: "CRITICAL",
          confidence: "HIGH",
          confidenceReason: `Deterministic Docker/Kubernetes registry auth rule (${entry.registryHost})`,
          fileLocation: file.filename,
          lineStart: targetLine,
          lineEnd: targetLine,
          codeSnippet: safeSnippet,
          description: `[${DOCKER_AUTH_RULE_IDS.REGISTRY_AUTH_CONFIG}] (CWE-522) Embedded container registry credentials detected for registry host \`${entry.registryHost}\` inside \`${file.filename}\` (masked: \`${entry.maskedCredential}\`).\n\n${remediation}`,
          remediation,
          guidance: remediation,
          cwe: "CWE-522",
          matchedSignatures: [DOCKER_AUTH_RULE_IDS.REGISTRY_AUTH_CONFIG],
          fingerprint: computeFingerprint(repositoryId, file.filename, "Secret", sigInput),
          dynamicFingerprint: computeDynamicFingerprint(
            repositoryId,
            file.filename,
            "Secret",
            sigInput,
          ).fingerprint,
        });
      }
    }
  }

  return findings;
}
