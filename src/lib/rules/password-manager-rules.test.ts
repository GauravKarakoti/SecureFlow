import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig } from "@/lib/scanner/gate-config";
import {
  PASSWORD_MANAGER_RULE_IDS,
  detectPasswordManagerExport,
  runPasswordManagerExportRules,
} from "./password-manager-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

describe("Password Manager Export Rules (#3062)", () => {
  it("detects KeePass .kdbx, .kdb, and XML exports from content signatures regardless of filename at CRITICAL severity", () => {
    const kdbxBinary = "\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x00\x04\x00\x00binary-kdbx-payload";
    const kdbBinary = "\x03\xd9\xa2\x9a\x65\xfb\x4b\xb5\x03\x00\x02\x00binary-kdb-payload";
    const keepassXml = [
      '<?xml version="1.0" encoding="utf-8"?>',
      "<KeePassFile>",
      "  <Meta><Generator>KeePass</Generator></Meta>",
      "  <Root><Group><Entry><String><Key>Password</Key><Value>VaultPass_9mX2kR</Value></String></Entry></Group></Root>",
      "</KeePassFile>",
    ].join("\n");

    const findings = runPasswordManagerExportRules([
      { filename: "backups/opaque-vault-a.bin", patch: "", content: kdbxBinary },
      { filename: "backups/opaque-vault-b.dat", patch: "", content: kdbBinary },
      { filename: "backups/exported-keys.xml", patch: "", content: keepassXml },
    ]);

    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.severity === "CRITICAL")).toBe(true);
    expect(
      findings.every((f) =>
        f.matchedSignatures?.includes(PASSWORD_MANAGER_RULE_IDS.KEEPASS_EXPORT),
      ),
    ).toBe(true);
    expect(findings.every((f) => f.remediation?.toLowerCase().includes("rotate every"))).toBe(true);
    expect(JSON.stringify(findings)).not.toContain("VaultPass_9mX2kR");
  });

  it("detects Bitwarden unencrypted JSON, encrypted JSON, and CSV exports regardless of filename without leaking credentials", () => {
    const bwUnencryptedJson = JSON.stringify({
      encrypted: false,
      folders: [{ id: "1", name: "Infra" }],
      items: [
        {
          id: "i1",
          type: 1,
          name: "Root DB",
          login: {
            username: "bw-admin@acme.internal",
            password: "Bw_SecretValue_88kP2mN4",
          },
        },
      ],
    });

    const bwEncryptedJson = JSON.stringify({
      encrypted: true,
      encKeyValidation_abc: "2.testIvBase64Val|testCipherTextVal|testMacVal",
      data: "2.base64IvPart==|base64CipherPart==|base64MacPart==",
    });

    const bwCsv = [
      "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
      "Infra,0,login,Prod Panel,,,0,https://panel.acme.internal,ops,BwCsv_Pass_4nL7xQ9v,JBSWY3DPEHPK3PXP",
    ].join("\n");

    const findings = runPasswordManagerExportRules([
      { filename: "misc/blob-a.txt", patch: "", content: bwUnencryptedJson },
      { filename: "misc/blob-b.json", patch: "", content: bwEncryptedJson },
      { filename: "misc/table-c.txt", patch: "", content: bwCsv },
    ]);

    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.severity === "CRITICAL")).toBe(true);
    expect(
      findings.every((f) =>
        f.matchedSignatures?.includes(PASSWORD_MANAGER_RULE_IDS.BITWARDEN_EXPORT),
      ),
    ).toBe(true);

    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain("Bw_SecretValue_88kP2mN4");
    expect(serialized).not.toContain("BwCsv_Pass_4nL7xQ9v");
    expect(serialized).not.toContain("bw-admin@acme.internal");
  });

  it("detects 1Password .1pux ZIP archives, export.data JSON, and 1Password CSV exports regardless of filename", () => {
    const onepuxZipStub = "PK\x03\x04\x14\x00\x00\x00...export.attributes...export.data...";
    const onepuxDataJson = JSON.stringify({
      accounts: [
        {
          attrs: { accountName: "Acme" },
          vaults: [
            {
              attrs: { uuid: "v1", name: "Engineering" },
              items: [
                {
                  uuid: "item-1",
                  categoryUuid: "001",
                  overview: { title: "Prod API" },
                  details: {
                    loginFields: [
                      { designation: "username", value: "op-user@acme.internal" },
                      { designation: "password", value: "OnePassJson_Secret_2mQ9xL" },
                    ],
                  },
                },
              ],
            },
          ],
        },
      ],
    });

    const onepassCsv = [
      "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes",
      "Stripe Dashboard,https://dashboard.stripe.com,finance@acme.internal,OnePassCsv_Secret_7vN3pK,,false,false,finance,Primary",
    ].join("\n");

    const findings = runPasswordManagerExportRules([
      { filename: "misc/archive-without-ext.bin", patch: "", content: onepuxZipStub },
      { filename: "misc/export-dump.txt", patch: "", content: onepuxDataJson },
      { filename: "misc/export-rows.txt", patch: "", content: onepassCsv },
    ]);

    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.severity === "CRITICAL")).toBe(true);
    expect(
      findings.every((f) =>
        f.matchedSignatures?.includes(PASSWORD_MANAGER_RULE_IDS.ONEPASSWORD_EXPORT),
      ),
    ).toBe(true);
    expect(findings.every((f) => f.description.toLowerCase().includes("rotate"))).toBe(true);

    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain("OnePassJson_Secret_2mQ9xL");
    expect(serialized).not.toContain("OnePassCsv_Secret_7vN3pK");
  });

  it("ignores empty exports, normal CSV/JSON files, allowlisted sample files, respects disable flags, and produces zero safe-corpus hits", () => {
    const emptyBitwardenJson = JSON.stringify({ encrypted: false, folders: [], items: [] });
    const emptyBitwardenCsv =
      "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n";
    const empty1PasswordJson = JSON.stringify({
      accounts: [{ attrs: {}, vaults: [{ attrs: {}, items: [] }] }],
    });
    const ordinaryCsv = "id,title,url,owner\n1,Docs,https://docs.acme.internal,platform\n";

    expect(
      runPasswordManagerExportRules([
        { filename: "empty-bw.json", patch: "", content: emptyBitwardenJson },
        { filename: "empty-bw.csv", patch: "", content: emptyBitwardenCsv },
        { filename: "empty-1p.json", patch: "", content: empty1PasswordJson },
        { filename: "docs/catalog.csv", patch: "", content: ordinaryCsv },
      ]),
    ).toEqual([]);

    const sampleExport = {
      filename: "tests/fixtures/sample-bitwarden-export.json",
      patch: "",
      content: JSON.stringify({
        encrypted: false,
        folders: [],
        items: [
          {
            type: 1,
            name: "Sample",
            login: { username: "demo", password: "SamplePassword_99xYz" },
          },
        ],
      }),
    };

    // Flagged when not on allowlist
    expect(detectPasswordManagerExport(sampleExport)).not.toBeNull();
    expect(runPasswordManagerExportRules([sampleExport])).toHaveLength(1);

    // Not flagged when allowlisted by path or glob
    expect(
      runPasswordManagerExportRules([sampleExport], {
        allowlist: ["tests/fixtures/**"],
      }),
    ).toEqual([]);
    expect(
      runPasswordManagerExportRules([sampleExport], {
        allowlist: ["sample-bitwarden-export.json"],
      }),
    ).toEqual([]);

    // Disable resolver & .secureflow.json integration
    expect(runPasswordManagerExportRules([sampleExport], { enabled: false })).toEqual([]);
    expect(
      runPasswordManagerExportRules([sampleExport], {
        disabledRules: [PASSWORD_MANAGER_RULE_IDS.BITWARDEN_EXPORT],
      }),
    ).toEqual([]);

    const parsedConfig = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          passwordManagers: {
            enabled: true,
            allowlist: ["tests/fixtures/**"],
          },
        },
      }),
    );
    expect(parsedConfig.passwordManagerRulesEnabled).toBe(true);
    expect(parsedConfig.passwordManagerAllowlist).toEqual(["tests/fixtures/**"]);

    // Safe corpus zero false positives
    expect(runPasswordManagerExportRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
