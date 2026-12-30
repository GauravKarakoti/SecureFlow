import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import { parseSecureFlowConfig, resolveCredentialFileRuleOptions } from "@/lib/scanner/gate-config";
import {
  CREDENTIAL_FILE_REVOCATION_URLS,
  CREDENTIAL_FILE_RULE_IDS,
  runCredentialFileRules,
} from "./credential-file-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Apple .p8, Google OAuth & Firebase Admin Credential File Rules (#3068)", () => {
  it("detects Apple .p8 keys (APNs & App Store Connect), Google client_secret JSON, and Firebase Admin SDK JSON by structure", () => {
    // 1. Apple APNs .p8 -> CRITICAL + revocation page + file kind
    const apnsFindings = runCredentialFileRules([
      {
        filename: "certs/apple-apns-AuthKey_9X8Y7Z6W5V.vulnerable.p8",
        patch: toAddedPatch(readFixture("apple-apns-AuthKey_9X8Y7Z6W5V.vulnerable.p8")),
      },
    ]);
    expect(apnsFindings).toHaveLength(1);
    expect(apnsFindings[0]!.severity).toBe("CRITICAL");
    expect(apnsFindings[0]!.matchedSignatures).toContain(
      CREDENTIAL_FILE_RULE_IDS.APPLE_P8_PRIVATE_KEY,
    );
    expect(apnsFindings[0]!.description).toContain("Apple APNs .p8");
    expect(apnsFindings[0]!.description).toContain(CREDENTIAL_FILE_REVOCATION_URLS.APPLE_APNS);
    expect(apnsFindings[0]!.codeSnippet).toContain(REDACTION_PLACEHOLDER);

    // 2. Apple App Store Connect .p8 -> CRITICAL + App Store Connect revocation link
    const ascFindings = runCredentialFileRules([
      {
        filename: "fastlane/AuthKey_3A4B5C6D7E.p8",
        patch: toAddedPatch(readFixture("apple-appstore-AuthKey_3A4B5C6D7E.vulnerable.p8")),
      },
    ]);
    expect(ascFindings).toHaveLength(1);
    expect(ascFindings[0]!.severity).toBe("CRITICAL");
    expect(ascFindings[0]!.description).toContain("App Store Connect");
    expect(ascFindings[0]!.description).toContain(
      CREDENTIAL_FILE_REVOCATION_URLS.APPLE_APP_STORE_CONNECT,
    );

    // 3. Google OAuth client_secret JSON detected purely by structure (even under an arbitrary JSON filename)
    const googleSecret = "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Z";
    const oauthFindings = runCredentialFileRules([
      {
        filename: "config/arbitrary-oauth-creds.json",
        patch: toAddedPatch(readFixture("google-client-secret.vulnerable.json")),
      },
    ]);
    expect(oauthFindings).toHaveLength(1);
    expect(oauthFindings[0]!.severity).toBe("HIGH");
    expect(oauthFindings[0]!.matchedSignatures).toContain(
      CREDENTIAL_FILE_RULE_IDS.GOOGLE_OAUTH_CLIENT_SECRET_FILE,
    );
    expect(oauthFindings[0]!.description).toContain("Google OAuth 2.0 Client Secret JSON");
    expect(oauthFindings[0]!.description).toContain(
      CREDENTIAL_FILE_REVOCATION_URLS.GOOGLE_OAUTH_CLIENT,
    );
    expect(oauthFindings[0]!.codeSnippet).not.toContain(googleSecret);
    expect(oauthFindings[0]!.description).not.toContain(googleSecret);

    // 4. Firebase Admin SDK JSON detected purely by structure -> CRITICAL + revocation page + masked private key
    const firebaseFindings = runCredentialFileRules([
      {
        filename: "secrets/prod-backend-credentials.json",
        patch: toAddedPatch(readFixture("firebase-adminsdk.vulnerable.json")),
      },
    ]);
    expect(firebaseFindings).toHaveLength(1);
    expect(firebaseFindings[0]!.severity).toBe("CRITICAL");
    expect(firebaseFindings[0]!.matchedSignatures).toContain(
      CREDENTIAL_FILE_RULE_IDS.FIREBASE_ADMIN_SERVICE_ACCOUNT,
    );
    expect(firebaseFindings[0]!.description).toContain("Firebase Admin SDK Service Account JSON");
    expect(firebaseFindings[0]!.description).toContain(
      CREDENTIAL_FILE_REVOCATION_URLS.FIREBASE_ADMIN_SDK,
    );
    expect(firebaseFindings[0]!.codeSnippet).not.toContain("MIGTAgEAMBMGByqGSM49");
    expect(firebaseFindings[0]!.description).not.toContain("9a8b7c6d5e4f3a2b");
  });

  it("ignores public Firebase client configs, safe negative fixtures, and placeholder secrets", () => {
    const safeFindings = runCredentialFileRules([
      {
        filename: "apple-apns-AuthKey_SAMPLE0001.safe.p8",
        patch: toAddedPatch(readFixture("apple-apns-AuthKey_SAMPLE0001.safe.p8")),
      },
      {
        filename: "google-client-secret.safe.json",
        patch: toAddedPatch(readFixture("google-client-secret.safe.json")),
      },
      {
        filename: "firebase-client-config.safe.json",
        patch: toAddedPatch(readFixture("firebase-client-config.safe.json")),
      },
      {
        filename: "android/app/google-services.json",
        patch: toAddedPatch(
          JSON.stringify({
            project_info: { project_number: "1234567890", project_id: "acme-app" },
            client: [{ oauth_client: [], api_key: [{ current_key: "AIzaSyPublicAndroidKey" }] }],
          }),
        ),
      },
    ]);
    expect(safeFindings).toEqual([]);
  });

  it("handles malformed JSON, non-object JSON, truncated .p8 keys, and binary payloads without crashing", () => {
    const malformed = runCredentialFileRules([
      {
        filename: "client_secret_corrupt.json",
        patch: toAddedPatch('{ "installed": { "client_secret": "GOCSPX-broken" '),
      },
      {
        filename: "firebase-adminsdk-corrupt.json",
        patch: toAddedPatch('["not", "an", "object"]'),
      },
      {
        filename: "certs/corrupt_AuthKey.p8",
        patch: toAddedPatch("-----BEGIN PRIVATE KEY-----\nnot-finished"),
      },
      {
        filename: "certs/empty_AuthKey.p8",
        patch: toAddedPatch(""),
      },
      {
        filename: "certs/binary.p8",
        patch: "",
        content: "-----BEGIN PRIVATE KEY-----\n\u0000\u0001\u0002\n-----END PRIVATE KEY-----",
      },
    ]);
    expect(malformed).toEqual([]);
  });

  it("masks GOCSPX secrets and PKCS#8 keys in maskFindingText & scrubCredentials and supports disable controls", () => {
    const gocsp = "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Z";
    expect(maskFindingText(`secret=${gocsp}`)).toContain(REDACTION_PLACEHOLDER);
    expect(maskFindingText(`secret=${gocsp}`)).not.toContain(gocsp);
    expect(scrubCredentials(`google token ${gocsp}`)).not.toContain(gocsp);

    const vulnFile = {
      filename: "client_secret_app.json",
      patch: toAddedPatch(readFixture("google-client-secret.vulnerable.json")),
    };
    expect(runCredentialFileRules([vulnFile], { enabled: false })).toEqual([]);
    expect(
      runCredentialFileRules([vulnFile], {
        disabledRules: [CREDENTIAL_FILE_RULE_IDS.GOOGLE_OAUTH_CLIENT_SECRET_FILE],
      }),
    ).toEqual([]);

    expect(
      resolveCredentialFileRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ credentialFileRulesEnabled: false })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveCredentialFileRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ rules: { credentialFiles: false } })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveCredentialFileRuleOptions(
        parseSecureFlowConfig(
          JSON.stringify({
            rules: { disabledRules: [CREDENTIAL_FILE_RULE_IDS.FIREBASE_ADMIN_SERVICE_ACCOUNT] },
          }),
        ),
      ).disabledRules,
    ).toContain(CREDENTIAL_FILE_RULE_IDS.FIREBASE_ADMIN_SERVICE_ACCOUNT);

    expect(runCredentialFileRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
