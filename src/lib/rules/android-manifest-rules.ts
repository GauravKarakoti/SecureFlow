/**
 * Deterministic AndroidManifest.xml Security Rules (#3195)
 *
 * Reuses mobile config parsing & diff reconstruction utilities from
 * `mobile-config-rules.ts` to inspect changed `AndroidManifest.xml` files for:
 *
 * 1. `SEC_ANDROID_MANIFEST_DEBUGGABLE` (`CWE-489`):
 *    `<application android:debuggable="true">`
 * 2. `SEC_ANDROID_MANIFEST_ALLOW_BACKUP` (`CWE-926`):
 *    `<application android:allowBackup="true">` without `android:fullBackupContent`
 *    or `android:dataExtractionRules`
 * 3. `SEC_ANDROID_MANIFEST_CLEARTEXT_TRAFFIC` (`CWE-319`):
 *    `<application android:usesCleartextTraffic="true">`
 * 4. `SEC_ANDROID_MANIFEST_EXPORTED_COMPONENT` (`CWE-926`):
 *    Exported `<activity>`, `<activity-alias>`, `<service>`, or `<receiver>`
 *    elements (`android:exported="true"`) lacking an `android:permission` guard
 *    or `<intent-filter>` justification.
 *
 * Debug-only build variants (e.g., `src/debug/AndroidManifest.xml`,
 * `src/androidTest/AndroidManifest.xml`) are automatically downgraded to `LOW`.
 */

import path from "node:path";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";
import {
  lineNumberAtOffset,
  reconstructNewSideSource,
  unescapeXmlEntities,
} from "./mobile-config-rules";

export const ANDROID_MANIFEST_RULE_IDS = {
  DEBUGGABLE_TRUE: "SEC_ANDROID_MANIFEST_DEBUGGABLE",
  ALLOW_BACKUP_NO_RULES: "SEC_ANDROID_MANIFEST_ALLOW_BACKUP",
  CLEARTEXT_TRAFFIC_TRUE: "SEC_ANDROID_MANIFEST_CLEARTEXT_TRAFFIC",
  EXPORTED_NO_JUSTIFICATION: "SEC_ANDROID_MANIFEST_EXPORTED_COMPONENT",
} as const;

export type AndroidManifestRuleId =
  (typeof ANDROID_MANIFEST_RULE_IDS)[keyof typeof ANDROID_MANIFEST_RULE_IDS];

export interface AndroidManifestRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
}

export interface AndroidManifestFindingDetail {
  ruleId: AndroidManifestRuleId;
  cwe: string;
  severity: Severity;
  elementName: string;
  componentName?: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  remediation: string;
  isDebugVariant: boolean;
}

interface ParsedXmlAttribute {
  name: string;
  value: string;
  offset: number;
}

interface ParsedXmlElement {
  tagName: string;
  openOffset: number;
  closeOffset: number;
  selfClosing: boolean;
  attributes: ParsedXmlAttribute[];
  innerContent: string;
}

const TARGET_MANIFEST_TAGS = new Set([
  "application",
  "activity",
  "activity-alias",
  "service",
  "receiver",
]);

const EXPORTED_COMPONENT_TAGS = new Set(["activity", "activity-alias", "service", "receiver"]);

export function isAndroidManifestFile(filename: string): boolean {
  const norm = filename.replace(/\\/g, "/");
  const base = path.posix.basename(norm).toLowerCase();
  return (
    base === "androidmanifest.xml" || /^androidmanifest(?:[-_.][a-z0-9._-]+)?\.xml$/.test(base)
  );
}

/**
 * Detects debug/test-only Android source sets where severity should be downgraded.
 */
export function isDebugAndroidManifestVariant(filename: string): boolean {
  const norm = filename.replace(/\\/g, "/").toLowerCase();
  if (/release/.test(norm)) {
    return false;
  }
  return /(?:^|[/._-])(?:debug|dev|androidtest|test|uitest)(?:[/._-]|$)/.test(norm);
}

function isPlaceholderAttrValue(raw: string): boolean {
  const trimmed = raw.trim();
  return (
    !trimmed ||
    trimmed.startsWith("${") ||
    trimmed.startsWith("@bool/") ||
    trimmed.startsWith("@string/")
  );
}

function parseAttributesFromTag(tagBody: string, tagBodyBaseOffset: number): ParsedXmlAttribute[] {
  const attrs: ParsedXmlAttribute[] = [];
  // Skip tag name at start of tagBody
  let idx = 0;
  while (idx < tagBody.length && !/\s/.test(tagBody[idx]!)) {
    idx++;
  }

  while (idx < tagBody.length) {
    while (idx < tagBody.length && /\s/.test(tagBody[idx]!)) {
      idx++;
    }
    if (idx >= tagBody.length) break;

    const nameStart = idx;
    while (idx < tagBody.length && /[A-Za-z0-9_.:-]/.test(tagBody[idx]!)) {
      idx++;
    }
    const attrName = tagBody.slice(nameStart, idx);
    if (!attrName) {
      idx++;
      continue;
    }

    while (idx < tagBody.length && /\s/.test(tagBody[idx]!)) {
      idx++;
    }
    if (tagBody[idx] !== "=") {
      continue;
    }
    idx++;
    while (idx < tagBody.length && /\s/.test(tagBody[idx]!)) {
      idx++;
    }

    const quote = tagBody[idx];
    if (quote !== '"' && quote !== "'") {
      continue;
    }
    idx++;
    const valStart = idx;
    const valEnd = tagBody.indexOf(quote, valStart);
    if (valEnd < 0) break;

    attrs.push({
      name: attrName,
      value: unescapeXmlEntities(tagBody.slice(valStart, valEnd)),
      offset: tagBodyBaseOffset + nameStart,
    });
    idx = valEnd + 1;
  }

  return attrs;
}

function getAttr(
  attrs: readonly ParsedXmlAttribute[],
  name: string,
): ParsedXmlAttribute | undefined {
  const target = name.toLowerCase();
  return attrs.find((a) => a.name.toLowerCase() === target);
}

function hasValidIntentFilterJustification(innerContent: string): boolean {
  if (!innerContent) return false;
  // Walk each <intent-filter>...</intent-filter> block safely without nested regex quantifiers.
  let searchPos = 0;
  const lower = innerContent.toLowerCase();
  while (searchPos < lower.length) {
    const start = lower.indexOf("<intent-filter", searchPos);
    if (start < 0) break;
    const openGt = lower.indexOf(">", start);
    if (openGt < 0) break;
    if (lower[openGt - 1] === "/") {
      searchPos = openGt + 1;
      continue;
    }
    const end = lower.indexOf("</intent-filter>", openGt + 1);
    if (end < 0) break;
    const filterBody = lower.slice(openGt + 1, end);
    if (filterBody.includes("<action") && filterBody.includes("android:name")) {
      return true;
    }
    searchPos = end + "</intent-filter>".length;
  }
  return false;
}

function collectManifestElements(source: string): ParsedXmlElement[] {
  const trimmed = source.trim();
  if (!trimmed || !/<manifest[\s>]/i.test(trimmed) || !/<\/manifest>/i.test(trimmed)) {
    return [];
  }

  const elements: ParsedXmlElement[] = [];
  let pos = 0;

  while (pos < source.length) {
    const lt = source.indexOf("<", pos);
    if (lt < 0) break;

    if (source.startsWith("<!--", lt)) {
      const commentEnd = source.indexOf("-->", lt + 4);
      pos = commentEnd < 0 ? source.length : commentEnd + 3;
      continue;
    }

    if (source.startsWith("<?", lt) || source.startsWith("<!", lt)) {
      const declEnd = source.indexOf(">", lt + 2);
      pos = declEnd < 0 ? source.length : declEnd + 1;
      continue;
    }

    const gt = source.indexOf(">", lt + 1);
    if (gt < 0) break;

    const rawTag = source.slice(lt + 1, gt);
    const trimmedTag = rawTag.trim();
    const selfClosing = trimmedTag.endsWith("/");
    const tagBody = (selfClosing ? trimmedTag.slice(0, -1) : trimmedTag).trim();
    const isClosing = tagBody.startsWith("/");
    const tagName = (isClosing ? tagBody.slice(1) : tagBody).split(/\s+/)[0]?.toLowerCase() ?? "";

    if (!isClosing && TARGET_MANIFEST_TAGS.has(tagName)) {
      const leadingWs = rawTag.length - rawTag.trimStart().length;
      const attributes = parseAttributesFromTag(tagBody, lt + 1 + leadingWs);

      let innerContent = "";
      let closeOffset = gt;

      if (!selfClosing && EXPORTED_COMPONENT_TAGS.has(tagName)) {
        const closingMarker = `</${tagName}>`;
        const closeIdx = source.toLowerCase().indexOf(closingMarker, gt + 1);
        if (closeIdx >= 0) {
          innerContent = source.slice(gt + 1, closeIdx);
          closeOffset = closeIdx + closingMarker.length;
        }
      }

      elements.push({
        tagName,
        openOffset: lt,
        closeOffset,
        selfClosing,
        attributes,
        innerContent,
      });
    }

    pos = gt + 1;
  }

  return elements;
}

/**
 * Inspects decoded `AndroidManifest.xml` source directly and returns detailed findings (#3195).
 */
export function scanSourceForAndroidManifest(
  source: string,
  filename: string,
): AndroidManifestFindingDetail[] {
  const trimmed = source.trim();
  if (!trimmed || trimmed.includes("\u0000")) {
    return [];
  }

  const elements = collectManifestElements(source);
  if (elements.length === 0) {
    return [];
  }

  const debugVariant = isDebugAndroidManifestVariant(filename);
  const findings: AndroidManifestFindingDetail[] = [];

  for (const el of elements) {
    if (el.tagName === "application") {
      // 1. android:debuggable="true" (CWE-489)
      const debugAttr = getAttr(el.attributes, "android:debuggable");
      if (
        debugAttr &&
        !isPlaceholderAttrValue(debugAttr.value) &&
        debugAttr.value.trim().toLowerCase() === "true"
      ) {
        const line = lineNumberAtOffset(source, debugAttr.offset);
        findings.push({
          ruleId: ANDROID_MANIFEST_RULE_IDS.DEBUGGABLE_TRUE,
          cwe: "CWE-489",
          severity: debugVariant ? "LOW" : "HIGH",
          elementName: "application",
          fileLocation: filename,
          lineStart: line,
          lineEnd: line,
          snippet: `<application android:debuggable="true">`,
          description: `<application> sets \`android:debuggable="true"\` at line ${line}${debugVariant ? " in a debug build variant" : ""}, allowing attackers to attach debuggers and inspect app memory or bypass controls.`,
          remediation:
            'Remove `android:debuggable="true"` from `<application>` in `AndroidManifest.xml` and rely on Gradle build types (`buildTypes.debug.debuggable true`) so release APKs/AABs are never debuggable.',
          isDebugVariant: debugVariant,
        });
      }

      // 2. android:allowBackup="true" without rules (CWE-926)
      const backupAttr = getAttr(el.attributes, "android:allowBackup");
      if (
        backupAttr &&
        !isPlaceholderAttrValue(backupAttr.value) &&
        backupAttr.value.trim().toLowerCase() === "true"
      ) {
        const fullBackupContent = getAttr(el.attributes, "android:fullBackupContent");
        const dataExtractionRules = getAttr(el.attributes, "android:dataExtractionRules");
        const hasRules =
          Boolean(fullBackupContent?.value.trim()) || Boolean(dataExtractionRules?.value.trim());

        if (!hasRules) {
          const line = lineNumberAtOffset(source, backupAttr.offset);
          findings.push({
            ruleId: ANDROID_MANIFEST_RULE_IDS.ALLOW_BACKUP_NO_RULES,
            cwe: "CWE-926",
            severity: debugVariant ? "LOW" : "MEDIUM",
            elementName: "application",
            fileLocation: filename,
            lineStart: line,
            lineEnd: line,
            snippet: `<application android:allowBackup="true">`,
            description: `<application> enables \`android:allowBackup="true"\` without \`android:fullBackupContent\` or \`android:dataExtractionRules\` rules at line ${line}, exposing app private data via ADB/cloud backups.`,
            remediation:
              'Set `android:allowBackup="false"` on `<application>`, or define explicit exclusion rules with `android:fullBackupContent="@xml/backup_rules"` and `android:dataExtractionRules="@xml/data_extraction_rules"`.',
            isDebugVariant: debugVariant,
          });
        }
      }

      // 3. android:usesCleartextTraffic="true" (CWE-319)
      const cleartextAttr = getAttr(el.attributes, "android:usesCleartextTraffic");
      if (
        cleartextAttr &&
        !isPlaceholderAttrValue(cleartextAttr.value) &&
        cleartextAttr.value.trim().toLowerCase() === "true"
      ) {
        const line = lineNumberAtOffset(source, cleartextAttr.offset);
        findings.push({
          ruleId: ANDROID_MANIFEST_RULE_IDS.CLEARTEXT_TRAFFIC_TRUE,
          cwe: "CWE-319",
          severity: debugVariant ? "LOW" : "HIGH",
          elementName: "application",
          fileLocation: filename,
          lineStart: line,
          lineEnd: line,
          snippet: `<application android:usesCleartextTraffic="true">`,
          description: `<application> enables \`android:usesCleartextTraffic="true"\` at line ${line}${debugVariant ? " in a debug build variant" : ""}, permitting unencrypted HTTP traffic prone to interception.`,
          remediation:
            'Set `android:usesCleartextTraffic="false"` and configure `android:networkSecurityConfig="@xml/network_security_config"` to require HTTPS/TLS across domains.',
          isDebugVariant: debugVariant,
        });
      }
      continue;
    }

    // 4. Exported activity / activity-alias / service / receiver without permission or intent-filter justification (CWE-926)
    if (EXPORTED_COMPONENT_TAGS.has(el.tagName)) {
      const exportedAttr = getAttr(el.attributes, "android:exported");
      if (
        !exportedAttr ||
        isPlaceholderAttrValue(exportedAttr.value) ||
        exportedAttr.value.trim().toLowerCase() !== "true"
      ) {
        continue;
      }

      const permissionAttr = getAttr(el.attributes, "android:permission");
      if (permissionAttr && permissionAttr.value.trim().length > 0) {
        continue;
      }

      if (hasValidIntentFilterJustification(el.innerContent)) {
        continue;
      }

      const nameAttr = getAttr(el.attributes, "android:name");
      const componentLabel = nameAttr?.value ? ` (android:name="${nameAttr.value}")` : "";
      const line = lineNumberAtOffset(source, exportedAttr.offset);

      findings.push({
        ruleId: ANDROID_MANIFEST_RULE_IDS.EXPORTED_NO_JUSTIFICATION,
        cwe: "CWE-926",
        severity: debugVariant ? "LOW" : "HIGH",
        elementName: el.tagName,
        componentName: nameAttr?.value,
        fileLocation: filename,
        lineStart: line,
        lineEnd: line,
        snippet: `<${el.tagName}${nameAttr?.value ? ` android:name="${nameAttr.value}"` : ""} android:exported="true">`,
        description: `Exported \`<${el.tagName}>\`${componentLabel} sets \`android:exported="true"\` at line ${line} without an \`android:permission\` guard or \`<intent-filter>\` justification.`,
        remediation: `Set \`android:exported="false"\` on \`<${el.tagName}>\`${componentLabel}, or enforce a signature-level \`android:permission\` / documented \`<intent-filter>\` if external invocation is required.`,
        isDebugVariant: debugVariant,
      });
    }
  }

  return findings;
}

/**
 * Evaluates changed `AndroidManifest.xml` files deterministically (#3195).
 */
export function runAndroidManifestRules(
  fileChanges: readonly FileChange[],
  options: AndroidManifestRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "androidManifest",
  );

  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    if (!isAndroidManifestFile(file.filename)) {
      continue;
    }

    const { source, addedLineNumbers } = reconstructNewSideSource(file);
    if (!source.trim()) {
      continue;
    }

    const details = scanSourceForAndroidManifest(source, file.filename);
    for (const detail of details) {
      if (filter.isRuleDisabled(detail.ruleId)) {
        continue;
      }
      if (addedLineNumbers && !addedLineNumbers.has(detail.lineStart)) {
        continue;
      }

      const dedupKey = `${detail.ruleId}:${detail.fileLocation}:${detail.lineStart}:${detail.componentName ?? detail.elementName}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      const sigInput = `${detail.ruleId}:${detail.elementName}:${detail.componentName ?? ""}:${detail.snippet}`;
      const baseFp = computeFingerprint(repositoryId, file.filename, "Misconfig", sigInput);
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Misconfig",
        sigInput,
      ).fingerprint;

      findings.push({
        type: "Misconfig",
        category: "mobile-security",
        severity: detail.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic AndroidManifest.xml rule (${detail.ruleId})`,
        fileLocation: detail.fileLocation,
        lineStart: detail.lineStart,
        lineEnd: detail.lineEnd,
        codeSnippet: detail.snippet,
        description: `[${detail.ruleId}] (${detail.cwe}) ${detail.description}\n\n${detail.remediation}`,
        remediation: detail.remediation,
        guidance: detail.remediation,
        cwe: detail.cwe,
        matchedSignatures: [detail.ruleId],
        complianceTags: ["MOBILE_SECURITY", detail.cwe],
        fingerprint: baseFp,
        dynamicFingerprint: dynFp,
      });
    }
  }

  return findings;
}
