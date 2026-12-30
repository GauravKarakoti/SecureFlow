import { describe, expect, it } from "vitest";
import {
  IOT_EMBEDDED_RULE_IDS,
  isHomeAssistantSecretsFile,
  runIotEmbeddedRules,
} from "./iot-embedded-rules";
import { REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";

describe("Embedded, Arduino/ESP32, MQTT & Home Assistant secrets.yaml rules (#3073)", () => {
  it("detects hardcoded WiFi SSID & password constants and WiFi.begin in Arduino & ESP32 sketches", () => {
    const wifiSsid = "CorpFactoryNet_5G";
    const wifiPass = "SuperSecretFactoryWifi2026!";

    const findings = runIotEmbeddedRules([
      {
        filename: "firmware/esp32_sensor.ino",
        patch: "",
        status: "added",
        content: [
          "#include <WiFi.h>",
          `const char* WIFI_SSID = "${wifiSsid}";`,
          `const char* WIFI_PASS = "${wifiPass}";`,
          `#define AP_PASS "FallbackApSecret99"`,
          `WiFi.begin("${wifiSsid}", "${wifiPass}");`,
        ].join("\n"),
      },
    ]);

    expect(findings.length).toBeGreaterThanOrEqual(3);
    for (const f of findings) {
      expect(f.matchedSignatures).toContain(IOT_EMBEDDED_RULE_IDS.WIFI_CREDENTIALS);
      expect(f.remediation).toContain("arduino_secrets.h");
      expect(f.codeSnippet).not.toContain(wifiPass);
      expect(f.description).not.toContain(wifiPass);
    }

    expect(findings.some((f) => f.description.includes("`WIFI_SSID`"))).toBe(true);
    expect(findings.some((f) => f.description.includes("`WIFI_PASS`"))).toBe(true);
    expect(findings.some((f) => f.description.includes("`WiFi.begin(ssid, password)`"))).toBe(true);
    expect(findings.some((f) => f.codeSnippet?.includes(REDACTION_PLACEHOLDER))).toBe(true);
  });

  it("detects MQTT URLs with passwords, MQTT password settings, and IoT device tokens", () => {
    const mqttPass = "MqttBrokerPass99!";
    const aioKey = "aio_ProdAdafruitSecretKey123456";
    const blynkToken = "BlynkProdDeviceToken9876543210";

    const findings = runIotEmbeddedRules([
      {
        filename: "src/mqtt_bridge.cpp",
        patch: "",
        status: "added",
        content: [
          `const char* MQTT_URL = "mqtts://telemetry:${mqttPass}@broker.example.com:8883";`,
          `const char* MQTT_PASSWORD = "${mqttPass}";`,
          `#define BLYNK_AUTH_TOKEN "${blynkToken}"`,
          `#define ADAFRUIT_AIO_KEY "${aioKey}"`,
        ].join("\n"),
      },
    ]);

    expect(findings).toHaveLength(4);
    for (const f of findings) {
      expect(f.matchedSignatures).toContain(IOT_EMBEDDED_RULE_IDS.MQTT_CREDENTIALS);
      expect(f.codeSnippet).toContain(REDACTION_PLACEHOLDER);
      for (const secret of [mqttPass, aioKey, blynkToken]) {
        expect(f.codeSnippet).not.toContain(secret);
        expect(f.description).not.toContain(secret);
      }
    }
    expect(findings.some((f) => f.description.includes("`MQTT_PASSWORD`"))).toBe(true);
    expect(findings.some((f) => f.description.includes("`BLYNK_AUTH_TOKEN`"))).toBe(true);
    expect(findings.some((f) => f.description.includes("`ADAFRUIT_AIO_KEY`"))).toBe(true);
  });

  it("detects Home Assistant secrets.yaml entries while ignoring empty values and placeholders", () => {
    expect(isHomeAssistantSecretsFile("homeassistant/secrets.yaml")).toBe(true);
    expect(isHomeAssistantSecretsFile("esphome/secrets.yml")).toBe(true);
    expect(isHomeAssistantSecretsFile("secrets.example.yaml")).toBe(false);

    const hassWifiPass = "HassHomeNetworkSecret99!";
    const hassMqttPass = "HassMqttBrokerSecret88!";

    const findings = runIotEmbeddedRules([
      {
        filename: "homeassistant/secrets.yaml",
        patch: "",
        status: "added",
        content: [
          "# Home Assistant secrets",
          `wifi_password: "${hassWifiPass}"`,
          `mqtt_password: ${hassMqttPass}`,
          'empty_token: ""',
          "blank_key:",
          'placeholder_key: "YOUR_API_KEY"',
        ].join("\n"),
      },
    ]);

    expect(findings).toHaveLength(2);
    expect(findings.map((f) => f.lineStart)).toEqual([2, 3]);
    expect(findings[0]?.description).toContain("`wifi_password`");
    expect(findings[1]?.description).toContain("`mqtt_password`");
    for (const f of findings) {
      expect(f.matchedSignatures).toContain(IOT_EMBEDDED_RULE_IDS.HASS_SECRETS_YAML);
      expect(f.remediation).toContain("!secret");
      expect(f.remediation).toContain("secrets.yaml");
      expect(f.codeSnippet).not.toContain(hassWifiPass);
      expect(f.codeSnippet).not.toContain(hassMqttPass);
    }
  });

  it("ignores !secret tags, separate secrets header references, empty strings, and placeholders", () => {
    const safeFindings = runIotEmbeddedRules([
      {
        filename: "firmware/safe_sketch.ino",
        patch: "",
        content: [
          '#include "arduino_secrets.h"',
          "WiFi.begin(SECRET_SSID, SECRET_PASS);",
          'const char* WIFI_SSID = "YOUR_WIFI_SSID";',
          'const char* WIFI_PASS = "";',
          '#define MQTT_PASSWORD "CHANGEME"',
        ].join("\n"),
      },
      {
        filename: "esphome/living_room.yaml",
        patch: "",
        content: [
          "wifi:",
          "  ssid: !secret wifi_ssid",
          "  password: !secret wifi_password",
          "mqtt:",
          "  broker: broker.local",
          "  password: !secret mqtt_password",
        ].join("\n"),
      },
      {
        filename: "arduino_secrets.example.h",
        patch: "",
        content: 'const char* WIFI_PASS = "REPLACE_WITH_WIFI_PASSWORD";\n',
      },
    ]);

    expect(safeFindings).toEqual([]);
  });

  it("respects family and per-rule disable options", () => {
    const sample = [
      {
        filename: "sketch.ino",
        patch: "",
        content: 'const char* WIFI_PASS = "SecretWifiPassword99!";\n',
      },
    ];

    expect(runIotEmbeddedRules(sample, { enabled: false })).toEqual([]);
    expect(
      runIotEmbeddedRules(sample, {
        disabledRules: [IOT_EMBEDDED_RULE_IDS.WIFI_CREDENTIALS],
      }),
    ).toEqual([]);
  });
});
