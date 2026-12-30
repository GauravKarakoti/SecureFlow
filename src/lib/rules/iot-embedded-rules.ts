/**
 * Deterministic Embedded, IoT, Arduino, ESP32, MQTT & Home Assistant Credential Rules (#3073)
 *
 * Detects hardcoded credentials in embedded sketches and IoT configuration files:
 *  1. Arduino / ESP32 / ESPHome WiFi SSID & password constants, `#define`, and `WiFi.begin(...)` (`SEC_IOT_WIFI_CREDENTIALS`)
 *  2. MQTT URLs (`mqtt://`, `mqtts://`) with embedded passwords, MQTT client auth settings, and device tokens (`SEC_IOT_MQTT_CREDENTIALS`)
 *  3. Home Assistant / ESPHome `secrets.yaml` entries (`SEC_IOT_HASS_SECRETS_YAML`)
 *
 * Safeguards:
 *  - Ignores empty strings (`""`, `''`), `!secret` tags, variable/env references, and placeholders
 *    (`YOUR_SSID`, `YOUR_WIFI_PASSWORD`, `changeme`, `SECRET_SSID`, etc.).
 *  - Names the exact constant or property in each finding description.
 *  - Masks secret values in snippets and descriptions, and provides remediation guidance
 *    for separate `arduino_secrets.h` / `.gitignore`-excluded `secrets.yaml` files.
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText, REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";
import { isRemovedFileChange, type RuleFileChange } from "./rule-contracts";

export const IOT_EMBEDDED_RULE_IDS = {
  WIFI_CREDENTIALS: "SEC_IOT_WIFI_CREDENTIALS",
  MQTT_CREDENTIALS: "SEC_IOT_MQTT_CREDENTIALS",
  HASS_SECRETS_YAML: "SEC_IOT_HASS_SECRETS_YAML",
} as const;

export type IotEmbeddedRuleId = (typeof IOT_EMBEDDED_RULE_IDS)[keyof typeof IOT_EMBEDDED_RULE_IDS];

export interface IotEmbeddedRuleOptions {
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

const MAX_SCAN_LINES = 4000;
const MAX_LINE_CHARS = 8192;

const SKETCH_REMEDIATION = [
  "1. Move WiFi, MQTT, and device credentials out of your sketch into a separate `arduino_secrets.h` (or `secrets.h`) header containing `SECRET_SSID`, `SECRET_PASS`, `SECRET_MQTT_PASS`, etc.",
  "2. Commit only `arduino_secrets.h.example` with placeholders, add `arduino_secrets.h` / `secrets.h` to `.gitignore`, and reference the header constants in your sketch (`WiFi.begin(SECRET_SSID, SECRET_PASS)`).",
].join("\n");

const HASS_REMEDIATION = [
  "1. Never commit a populated `secrets.yaml` / `secrets.yml` file to version control (`git rm --cached secrets.yaml`).",
  "2. Add `secrets.yaml` to `.gitignore`, commit a `secrets.example.yaml` with blank or placeholder values, and reference values safely using `!secret <key>` inside `configuration.yaml`.",
].join("\n");

const IGNORABLE_IOT_LITERAL_RE =
  /^(?:!secret\b|process\.env|os\.|getenv|\$\{?|<[^>]+>|\{\{[^}]+\}\}|\[?(?:REDACTED|MASKED|OMITTED|HIDDEN|SECRET)\]?|SECRET_(?:SSID|WIFI|PASS|PASSWORD|MQTT|TOKEN|KEY)|MY_(?:SSID|WIFI|PASSWORD)|WIFI_(?:SSID|PASS|PASSWORD)|YOUR[_-]?[A-Z0-9_]*|ENTER[_-]?[A-Z0-9_]*|REPLACE[_-]?[A-Z0-9_]*|CHANGE[_-]?ME|CHANGEME|SSID_HERE|PASSWORD_HERE|PLACEHOLDER|EXAMPLE|SAMPLE|TEST_?(?:SSID|PASS|PASSWORD|TOKEN)|DUMMY|NONE|NULL|xxx+|\*{3,})/i;

// 1. Arduino / ESP32 WiFi constants & #define
const C_DEFINE_WIFI_RE =
  /^[ \t]*#define[ \t]+((?:WIFI|WLAN|STA|AP)[A-Za-z0-9_]*(?:SSID|PASS(?:WORD)?|PSK)|SSID|WIFI_PW)[ \t]+(["'])([^"'\r\n]{1,256})\2/i;

const C_VAR_WIFI_RE =
  /\b([A-Za-z_][A-Za-z0-9_]*(?:wifi|wlan)[A-Za-z0-9_]*(?:ssid|pass(?:word)?|psk|key)|(?:ssid|wifiPass|wifiPassword|wifi_pass|wifi_password|wifi_ssid))[ \t]*(?:\[[ \t]*\d*[ \t]*\])?[ \t]*=[ \t]*(["'])([^"'\r\n]{1,256})\2/i;

const ESP_STRUCT_WIFI_RE = /\.(ssid|password)[ \t]*=[ \t]*(["'])([^"'\r\n]{1,256})\2/i;

const WIFI_BEGIN_CALL_RE =
  /\b(?:WiFi|wlan)\.(?:begin|connect)\([ \t]*(["'])([^"'\r\n]{1,128})\1[ \t]*,[ \t]*(["'])([^"'\r\n]{1,256})\3/i;

// 2. MQTT URLs, credentials, and device tokens
const MQTT_URL_RE =
  /\b(mqtts?):\/\/[^:/\s"'`<>]{1,128}:([^@\s"'`<>]{1,256})@[A-Za-z0-9._-]+(?::\d{1,5})?/i;

const MQTT_CRED_ASSIGN_RE =
  /\b(MQTT_[A-Za-z0-9_]*(?:PASS(?:WORD)?|TOKEN|SECRET|KEY)|mqtt_?(?:pass(?:word)?|secret|token)|(?:BLYNK_AUTH_TOKEN|THINGSBOARD_TOKEN|ADAFRUIT_AIO_KEY|DEVICE_TOKEN|IOT_DEVICE_TOKEN))\b[ \t]*(?:\[[ \t]*\])?[ \t]*[:=][ \t]*(["'])([^"'\r\n]{1,256})\2/i;

const MQTT_DEFINE_RE =
  /^[ \t]*#define[ \t]+(MQTT_[A-Za-z0-9_]*(?:PASS(?:WORD)?|TOKEN|SECRET|KEY)|BLYNK_AUTH_TOKEN|DEVICE_TOKEN|ADAFRUIT_AIO_KEY)[ \t]+(["'])([^"'\r\n]{1,256})\2/i;

const MQTT_CONNECT_CALL_RE =
  /\b(?:mqtt(?:Client)?|pubsub)\.(?:connect|username_pw_set)\([ \t]*(?:(?:"[^"\r\n]{1,128}"|'[^'\r\n]{1,128}'|[^\s,"'\r\n][^,\r\n]{0,128}),[ \t]*)?(?:"[^"\r\n]{1,128}"|'[^'\r\n]{1,128}'|[^\s,"'\r\n][^,\r\n]{0,128}),[ \t]*(["'])([^"'\r\n]{1,256})\1/i;

const YAML_KEY_VALUE_RE = /^[ \t]*([A-Za-z0-9_.-]+)[ \t]*:[ \t]*(.*)$/;

export function isHomeAssistantSecretsFile(filename: string): boolean {
  if (!filename || typeof filename !== "string") return false;
  const base = path.posix.basename(filename.trim().replace(/\\/g, "/")).toLowerCase();
  return base === "secrets.yaml" || base === "secrets.yml";
}

function isYamlIoTFile(filename: string): boolean {
  if (!filename || typeof filename !== "string") return false;
  const lower = filename.trim().toLowerCase();
  return lower.endsWith(".yaml") || lower.endsWith(".yml");
}

function isSecretsHeaderTemplateOrExample(filename: string): boolean {
  const lower = filename.trim().toLowerCase();
  return (
    lower.includes(".example") ||
    lower.includes(".sample") ||
    lower.includes(".template") ||
    lower.endsWith("secrets.example.yaml") ||
    lower.endsWith("secrets.example.yml")
  );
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

function stripYamlValue(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  if (trimmed.startsWith('"')) {
    const endIdx = trimmed.indexOf('"', 1);
    return endIdx > 0 ? trimmed.slice(1, endIdx).trim() : trimmed.slice(1).trim();
  }
  if (trimmed.startsWith("'")) {
    const endIdx = trimmed.indexOf("'", 1);
    return endIdx > 0 ? trimmed.slice(1, endIdx).trim() : trimmed.slice(1).trim();
  }
  const commentIdx = trimmed.search(/[ \t]+#/);
  const withoutComment = commentIdx >= 0 ? trimmed.slice(0, commentIdx) : trimmed;
  return withoutComment.trim();
}

function isIgnorableIotValue(
  rawValue: string,
  customPlaceholders: readonly string[],
  allowShortSsid = false,
): boolean {
  const trimmed = rawValue.trim();
  if (!trimmed) return true;
  if (!allowShortSsid && trimmed.length < 4) return true;
  if (allowShortSsid && trimmed.length < 2) return true;
  if (IGNORABLE_IOT_LITERAL_RE.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  if (trimmed.includes("$") || trimmed.includes("`")) return true;
  return false;
}

/**
 * Inspects added/changed embedded, Arduino/ESP32, MQTT, ESPHome, and Home Assistant
 * `secrets.yaml` files for hardcoded WiFi passwords/SSIDs, MQTT URLs/passwords,
 * device tokens, and `secrets.yaml` entries (#3073).
 */
export function runIotEmbeddedRules(
  fileChanges: readonly RuleFileChange[],
  options: IotEmbeddedRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "iotEmbedded",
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
    if (isSecretsHeaderTemplateOrExample(file.filename)) continue;

    const lines = extractLines(file);
    if (lines.length === 0) continue;

    const fullText = lines.map((l) => l.content).join("\n");
    const hassSecretsFile = isHomeAssistantSecretsFile(file.filename);
    const yamlFile = isYamlIoTFile(file.filename);
    const hasEspOrWifiContext = /\b(?:wifi|wlan|esp_wifi|WiFi\.begin|wifi_config_t)\b/i.test(
      fullText,
    );
    const hasMqttYamlContext = /\bmqtt\s*:/i.test(fullText);

    const recordFinding = (params: {
      ruleId: IotEmbeddedRuleId;
      severity: Severity;
      ecosystem: string;
      propertyName: string;
      lineNumber: number;
      lineText: string;
      rawSecret: string;
      remediation: string;
      allowShort?: boolean;
      extraContextLine?: boolean;
    }) => {
      if (filter.isRuleDisabled(params.ruleId)) return;
      if (isIgnorableIotValue(params.rawSecret, customPlaceholders, params.allowShort)) return;

      const dedupKey = `${file.filename}:${params.lineNumber}:${params.ruleId}:${params.propertyName}`;
      if (seenKeys.has(dedupKey)) return;
      seenKeys.add(dedupKey);

      const isPasswordLike = /pass|psk|pwd|token|secret|key/i.test(params.propertyName);
      const maskedToken = isPasswordLike
        ? REDACTION_PLACEHOLDER
        : maskSecretValue(params.rawSecret);
      const safeSnippet = maskFindingText(
        params.lineText.trim().split(params.rawSecret).join(maskedToken),
      );

      const standardFp = computeFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${params.ruleId}:${params.propertyName}:${safeSnippet}`,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${params.ruleId}:${params.propertyName}:${safeSnippet}`,
      );

      findings.push({
        type: "Secret",
        severity: params.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic ${params.ecosystem} credential rule: ${params.ruleId}`,
        fileLocation: file.filename,
        lineStart: params.lineNumber,
        lineEnd: params.lineNumber,
        codeSnippet: safeSnippet,
        description: `[${params.ruleId}] (${params.ecosystem} / CWE-798) Hardcoded credential in property/constant \`${params.propertyName}\` inside \`${file.filename}\` at line ${params.lineNumber}. Embedded credentials in sketches and IoT configs can expose local networks and cloud brokers.\n\n${params.remediation}`,
        remediation: params.remediation,
        guidance: params.remediation,
        cwe: "CWE-798",
        matchedSignatures: [params.ruleId],
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      });
    };

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      if (line.kind !== "added") continue;
      const text = line.content;
      const trimmed = text.trim();
      if (
        !trimmed ||
        (trimmed.startsWith("#") && !trimmed.startsWith("#define")) ||
        trimmed.startsWith("//")
      ) {
        continue;
      }

      // 1. Home Assistant / ESPHome `secrets.yaml`
      if (hassSecretsFile && yamlFile) {
        const kv = YAML_KEY_VALUE_RE.exec(text);
        if (kv) {
          const propName = kv[1]!;
          const rawVal = stripYamlValue(kv[2] ?? "");
          if (rawVal && !rawVal.startsWith("|") && !rawVal.startsWith(">")) {
            recordFinding({
              ruleId: IOT_EMBEDDED_RULE_IDS.HASS_SECRETS_YAML,
              severity: "HIGH",
              ecosystem: "Home Assistant secrets.yaml",
              propertyName: propName,
              lineNumber: line.number,
              lineText: text,
              rawSecret: rawVal,
              remediation: HASS_REMEDIATION,
              allowShort: false,
            });
          }
        }
        continue;
      }

      // 2. Arduino / ESP32 `#define WIFI_*` & constants
      const cDefineWifi = C_DEFINE_WIFI_RE.exec(text);
      if (cDefineWifi?.[1] && cDefineWifi[3]) {
        const constName = cDefineWifi[1];
        const isSsid = /ssid/i.test(constName) && !/pass|psk/i.test(constName);
        recordFinding({
          ruleId: IOT_EMBEDDED_RULE_IDS.WIFI_CREDENTIALS,
          severity: isSsid ? "MEDIUM" : "HIGH",
          ecosystem: "Arduino / ESP32",
          propertyName: constName,
          lineNumber: line.number,
          lineText: text,
          rawSecret: cDefineWifi[3],
          remediation: SKETCH_REMEDIATION,
          allowShort: isSsid,
        });
      }

      const cVarWifi = C_VAR_WIFI_RE.exec(text);
      if (cVarWifi?.[1] && cVarWifi[3]) {
        const constName = cVarWifi[1];
        const isSsid = /ssid/i.test(constName) && !/pass|psk/i.test(constName);
        recordFinding({
          ruleId: IOT_EMBEDDED_RULE_IDS.WIFI_CREDENTIALS,
          severity: isSsid ? "MEDIUM" : "HIGH",
          ecosystem: "Arduino / ESP32",
          propertyName: constName,
          lineNumber: line.number,
          lineText: text,
          rawSecret: cVarWifi[3],
          remediation: SKETCH_REMEDIATION,
          allowShort: isSsid,
        });
      }

      if (hasEspOrWifiContext) {
        const structWifi = ESP_STRUCT_WIFI_RE.exec(text);
        if (structWifi?.[1] && structWifi[3]) {
          const field = structWifi[1].toLowerCase();
          const isSsid = field === "ssid";
          recordFinding({
            ruleId: IOT_EMBEDDED_RULE_IDS.WIFI_CREDENTIALS,
            severity: isSsid ? "MEDIUM" : "HIGH",
            ecosystem: "ESP-IDF / ESP32",
            propertyName: `.sta.${field}`,
            lineNumber: line.number,
            lineText: text,
            rawSecret: structWifi[3],
            remediation: SKETCH_REMEDIATION,
            allowShort: isSsid,
          });
        }
      }

      const beginCall = WIFI_BEGIN_CALL_RE.exec(text);
      if (beginCall?.[4]) {
        recordFinding({
          ruleId: IOT_EMBEDDED_RULE_IDS.WIFI_CREDENTIALS,
          severity: "HIGH",
          ecosystem: "Arduino / ESP32",
          propertyName: "WiFi.begin(ssid, password)",
          lineNumber: line.number,
          lineText: text,
          rawSecret: beginCall[4],
          remediation: SKETCH_REMEDIATION,
        });
      }

      // 3. MQTT URLs (`mqtt://` / `mqtts://`) with embedded passwords
      const mqttUrl = MQTT_URL_RE.exec(text);
      if (mqttUrl?.[2]) {
        recordFinding({
          ruleId: IOT_EMBEDDED_RULE_IDS.MQTT_CREDENTIALS,
          severity: "CRITICAL",
          ecosystem: "MQTT",
          propertyName: `${mqttUrl[1]!.toLowerCase()}://broker-url`,
          lineNumber: line.number,
          lineText: text,
          rawSecret: mqttUrl[2],
          remediation: SKETCH_REMEDIATION,
        });
      }

      const mqttDefine = MQTT_DEFINE_RE.exec(text);
      if (mqttDefine?.[1] && mqttDefine[3]) {
        recordFinding({
          ruleId: IOT_EMBEDDED_RULE_IDS.MQTT_CREDENTIALS,
          severity: "HIGH",
          ecosystem: "MQTT / IoT Device",
          propertyName: mqttDefine[1],
          lineNumber: line.number,
          lineText: text,
          rawSecret: mqttDefine[3],
          remediation: SKETCH_REMEDIATION,
        });
      }

      const mqttAssign = MQTT_CRED_ASSIGN_RE.exec(text);
      if (mqttAssign?.[1] && mqttAssign[3]) {
        recordFinding({
          ruleId: IOT_EMBEDDED_RULE_IDS.MQTT_CREDENTIALS,
          severity: "HIGH",
          ecosystem: "MQTT / IoT Device",
          propertyName: mqttAssign[1],
          lineNumber: line.number,
          lineText: text,
          rawSecret: mqttAssign[3],
          remediation: SKETCH_REMEDIATION,
        });
      }

      const mqttCall = MQTT_CONNECT_CALL_RE.exec(text);
      if (mqttCall?.[2]) {
        recordFinding({
          ruleId: IOT_EMBEDDED_RULE_IDS.MQTT_CREDENTIALS,
          severity: "HIGH",
          ecosystem: "MQTT Client",
          propertyName: "mqtt.connect/username_pw_set password",
          lineNumber: line.number,
          lineText: text,
          rawSecret: mqttCall[2],
          remediation: SKETCH_REMEDIATION,
        });
      }

      // 4. ESPHome / Home Assistant YAML inline `wifi:` or `mqtt:` settings (ignoring `!secret`)
      if (yamlFile && !hassSecretsFile) {
        const kv = YAML_KEY_VALUE_RE.exec(text);
        if (kv) {
          const propName = kv[1]!;
          const rawVal = stripYamlValue(kv[2] ?? "");
          if (rawVal && !rawVal.startsWith("!secret")) {
            const lowerProp = propName.toLowerCase();
            if (lowerProp === "password" || lowerProp === "ap_password") {
              const prevBlock = lines
                .slice(Math.max(0, i - 6), i + 1)
                .map((l) => l.content)
                .join("\n");
              if (/\bwifi\s*:/.test(prevBlock)) {
                recordFinding({
                  ruleId: IOT_EMBEDDED_RULE_IDS.WIFI_CREDENTIALS,
                  severity: "HIGH",
                  ecosystem: "ESPHome / YAML",
                  propertyName: propName,
                  lineNumber: line.number,
                  lineText: text,
                  rawSecret: rawVal,
                  remediation: HASS_REMEDIATION,
                });
              } else if (hasMqttYamlContext && /\bmqtt\s*:/.test(prevBlock)) {
                recordFinding({
                  ruleId: IOT_EMBEDDED_RULE_IDS.MQTT_CREDENTIALS,
                  severity: "HIGH",
                  ecosystem: "MQTT YAML Config",
                  propertyName: `mqtt.${propName}`,
                  lineNumber: line.number,
                  lineText: text,
                  rawSecret: rawVal,
                  remediation: HASS_REMEDIATION,
                });
              }
            }
          }
        }
      }
    }
  }

  return findings;
}
