import { describe, expect, it } from "vitest";
import {
  MOBILE_CONFIG_RULE_IDS,
  classifyMobileConfigFormat,
  runMobileConfigRules,
  scanSourceForMobileConfig,
} from "./mobile-config-rules";

const FAKE_FIREBASE_WEB_KEY = "AIza" + "SyDummyPublicFirebaseClientKey123456";
const FAKE_SIGNING_PASS = "ReleaseKeystorePass!9876";
const FAKE_CLIENT_SECRET = "oauth_secret_value_production_xyz987654";
const PEM_HEADER = "-----BEGIN RSA" + " PRIVATE KEY-----";
const FAKE_PRIVATE_KEY_PEM = `${PEM_HEADER}\nMIIEowIBAAKCAQEAtestkeymaterial\n-----END RSA PRIVATE KEY-----`;

describe("mobile-config-rules (#2849)", () => {
  it("classifies Firebase JSON, iOS plist, Android strings.xml, and gradle.properties accurately", () => {
    expect(classifyMobileConfigFormat("android/app/google-services.json")).toBe("firebase-json");
    expect(classifyMobileConfigFormat("config/firebase-adminsdk.json")).toBe("firebase-json");
    expect(classifyMobileConfigFormat("ios/Runner/GoogleService-Info.plist")).toBe("ios-plist");
    expect(classifyMobileConfigFormat("ios/App/Info.plist")).toBe("ios-plist");
    expect(classifyMobileConfigFormat("android/app/src/main/res/values/strings.xml")).toBe(
      "android-strings-xml",
    );
    expect(classifyMobileConfigFormat("android/gradle.properties")).toBe("gradle-properties");
    expect(classifyMobileConfigFormat("src/index.ts")).toBeNull();
  });

  it("treats public Firebase client identifiers in google-services.json as INFO and service-account keys as HIGH", () => {
    const googleServicesJson = JSON.stringify(
      {
        project_info: {
          project_number: "1234567890",
          project_id: "acme-mobile-app",
          storage_bucket: "acme-mobile-app.appspot.com",
        },
        client: [
          {
            client_info: {
              mobilesdk_app_id: "1:1234567890:android:abcdef123456",
              android_client_info: { package_name: "com.acme.app" },
            },
            api_key: [{ current_key: FAKE_FIREBASE_WEB_KEY }],
          },
        ],
      },
      null,
      2,
    );

    const clientFindings = scanSourceForMobileConfig(
      googleServicesJson,
      "android/app/google-services.json",
    );
    expect(clientFindings.length).toBeGreaterThan(0);
    expect(clientFindings.every((f) => f.severity === "INFO")).toBe(true);
    expect(
      clientFindings.every((f) => f.ruleId === MOBILE_CONFIG_RULE_IDS.PUBLIC_CLIENT_IDENTIFIER),
    ).toBe(true);

    const serviceAccountJson = JSON.stringify(
      {
        type: "service_account",
        project_id: "acme-mobile-app",
        private_key_id: "key-id-987654321",
        private_key: FAKE_PRIVATE_KEY_PEM,
        client_email: "firebase-adminsdk@acme-mobile-app.iam.gserviceaccount.com",
      },
      null,
      2,
    );

    const saFindings = scanSourceForMobileConfig(
      serviceAccountJson,
      "config/firebase-adminsdk.json",
    );
    const highFindings = saFindings.filter((f) => f.severity === "HIGH");
    expect(highFindings.length).toBeGreaterThanOrEqual(2);
    const snippets = highFindings.map((f) => f.snippet).join("\n");
    expect(snippets).not.toContain("MIIEowIBAAKCAQEAtestkeymaterial");
  });

  it("parses iOS plist files separating HIGH secrets/signing keys from INFO client identifiers", () => {
    const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>API_KEY</key>
  <string>${FAKE_FIREBASE_WEB_KEY}</string>
  <key>GOOGLE_APP_ID</key>
  <string>1:1234567890:ios:abcdef123456</string>
  <key>CLIENT_SECRET</key>
  <string>${FAKE_CLIENT_SECRET}</string>
  <key>SigningPassword</key>
  <string>${FAKE_SIGNING_PASS}</string>
</dict>
</plist>`;

    const findings = scanSourceForMobileConfig(plist, "ios/Runner/GoogleService-Info.plist");
    const high = findings.filter((f) => f.severity === "HIGH");
    const info = findings.filter((f) => f.severity === "INFO");

    expect(high).toHaveLength(2);
    expect(info).toHaveLength(2);
    for (const f of high) {
      expect(f.snippet).not.toContain(FAKE_CLIENT_SECRET);
      expect(f.snippet).not.toContain(FAKE_SIGNING_PASS);
    }
  });

  it("parses Android strings.xml separating INFO client IDs from HIGH secrets", () => {
    const stringsXml = `<?xml version="1.0" encoding="utf-8"?>
<resources>
  <string name="app_name">SecureApp</string>
  <string name="google_api_key">${FAKE_FIREBASE_WEB_KEY}</string>
  <string name="google_app_id">1:1234567890:android:11223344</string>
  <string name="keystore_password">${FAKE_SIGNING_PASS}</string>
  <string name="oauth_client_secret">${FAKE_CLIENT_SECRET}</string>
</resources>`;

    const findings = scanSourceForMobileConfig(
      stringsXml,
      "android/app/src/main/res/values/strings.xml",
    );

    const high = findings.filter((f) => f.severity === "HIGH");
    const info = findings.filter((f) => f.severity === "INFO");

    expect(high).toHaveLength(2);
    expect(info).toHaveLength(2);
    expect(findings.some((f) => f.snippet.includes("app_name="))).toBe(false);
    expect(high.map((f) => f.snippet).join("\n")).not.toContain(FAKE_SIGNING_PASS);
  });

  it("parses gradle.properties flagging signing passwords as HIGH, client IDs as INFO, and ignoring build flags", () => {
    const gradleProps = [
      "# Project build properties",
      "org.gradle.jvmargs=-Xmx2048m",
      "android.useAndroidX=true",
      "signing.keyId=1234ABCD",
      "MYAPP_RELEASE_STORE_PASSWORD=" + FAKE_SIGNING_PASS,
      "signing.password=" + FAKE_SIGNING_PASS,
      "MYAPP_RELEASE_KEY_PASSWORD=${ENV_KEY_PASSWORD}",
      "FIREBASE_APP_ID=1:123456:android:998877",
    ].join("\n");

    const findings = scanSourceForMobileConfig(gradleProps, "android/gradle.properties");
    const high = findings.filter((f) => f.severity === "HIGH");
    const info = findings.filter((f) => f.severity === "INFO");

    expect(high).toHaveLength(2);
    expect(info).toHaveLength(1);
    expect(high.map((f) => f.snippet).join("\n")).not.toContain(FAKE_SIGNING_PASS);
    expect(findings.some((f) => f.snippet.includes("useAndroidX"))).toBe(false);
    expect(findings.some((f) => f.snippet.includes("signing.keyId"))).toBe(false);
  });

  it("skips malformed or binary mobile config files without throwing or failing the scan", () => {
    expect(
      scanSourceForMobileConfig("{ invalid json: ", "android/app/google-services.json"),
    ).toEqual([]);
    expect(scanSourceForMobileConfig("bplist00\u0000\u0001binary", "ios/App/Info.plist")).toEqual(
      [],
    );
    expect(
      scanSourceForMobileConfig("<plist><dict><key>API_KEY</key><string>abc", "ios/App/Info.plist"),
    ).toEqual([]);
    expect(
      scanSourceForMobileConfig(
        '<resources><string name="broken">unclosed',
        "android/app/src/main/res/values/strings.xml",
      ),
    ).toEqual([]);
    expect(scanSourceForMobileConfig("MYAPP=123\u0000binary", "android/gradle.properties")).toEqual(
      [],
    );
  });

  it("integrates with runMobileConfigRules over diff patches and respects disabled flags", () => {
    const patch = [
      "@@ -1,2 +1,4 @@",
      " org.gradle.jvmargs=-Xmx2048m",
      `+signing.password=${FAKE_SIGNING_PASS}`,
      "+FIREBASE_APP_ID=1:123456:android:abcdef",
    ].join("\n");

    const findings = runMobileConfigRules([{ filename: "android/gradle.properties", patch }]);
    expect(findings).toHaveLength(2);
    expect(findings[0].severity).toBe("HIGH");
    expect(findings[0].lineStart).toBe(2);
    expect(findings[0].codeSnippet).not.toContain(FAKE_SIGNING_PASS);
    expect(findings[1].severity).toBe("INFO");
    expect(findings[1].lineStart).toBe(3);

    expect(
      runMobileConfigRules([{ filename: "android/gradle.properties", patch }], { enabled: false }),
    ).toEqual([]);
    expect(
      runMobileConfigRules([{ filename: "android/gradle.properties", patch }], {
        disabledRules: [MOBILE_CONFIG_RULE_IDS.PUBLIC_CLIENT_IDENTIFIER],
      }),
    ).toHaveLength(1);
  });
});
