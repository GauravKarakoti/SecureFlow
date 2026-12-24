import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig, resolveUserDumpRuleOptions } from "@/lib/scanner/gate-config";
import { USER_DUMP_RULE_IDS, runUserDumpRules } from "./user-dump-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("SQL & CSV User Dump Password Hash Rules (#3064)", () => {
  it("detects SQL INSERT user dumps containing bcrypt, argon2, and PBKDF2 hashes regardless of filename and hides raw values", () => {
    const sqlContent = readFixture("user-dump-sql.vulnerable.txt");
    const bcryptHash = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";
    const argon2Hash =
      "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHR2YWx1ZQ$R9h7cIPz0giURNNX3kh2OPST9PgBkqquzi";
    const pbkdf2Hash = "pbkdf2_sha256$600000$abcdefghijkl$R9h7cIPz0giURNNX3kh2OPST9PgBkqquzi";

    const findings = runUserDumpRules([
      { filename: "exports/custom-archive-2026.dat", patch: toAddedPatch(sqlContent) },
    ]);

    expect(findings).toHaveLength(1);
    const f = findings[0]!;
    expect(f.severity).toBe("HIGH");
    expect(f.matchedSignatures).toContain(USER_DUMP_RULE_IDS.SQL_PASSWORD_HASHES);
    expect(f.description).toContain("3 SQL row(s)");
    expect(f.description).toContain("1 bcrypt, 1 argon2, 1 pbkdf2");

    // Zero raw emails or hashes anywhere in finding
    const serialized = JSON.stringify(f);
    expect(serialized).not.toContain("alice.corp@acmecorp.io");
    expect(serialized).not.toContain("bob.ops@acmecorp.io");
    expect(serialized).not.toContain("carol@acmecorp.io");
    expect(serialized).not.toContain(bcryptHash);
    expect(serialized).not.toContain(argon2Hash);
    expect(serialized).not.toContain(pbkdf2Hash);
  });

  it("detects CSV header user dumps containing bcrypt and scrypt hashes regardless of filename and masks outputs", () => {
    const csvContent = readFixture("user-dump-csv.vulnerable.csv");
    const scryptHash =
      "$scrypt$ln=16384,r=8,p=1$c29tZXNhbHR2YWx1ZQ$R9h7cIPz0giURNNX3kh2OPST9PgBkqquzi";

    const findings = runUserDumpRules([
      { filename: "artifacts/legacy-accounts.txt", patch: toAddedPatch(csvContent) },
    ]);

    expect(findings).toHaveLength(1);
    const f = findings[0]!;
    expect(f.severity).toBe("HIGH");
    expect(f.matchedSignatures).toContain(USER_DUMP_RULE_IDS.CSV_PASSWORD_HASHES);
    expect(f.description).toContain("2 row(s)");
    expect(f.description).toContain("1 bcrypt, 1 scrypt");

    const serialized = JSON.stringify(f);
    expect(serialized).not.toContain("alice.corp@acmecorp.io");
    expect(serialized).not.toContain("dave.eng@acmecorp.io");
    expect(serialized).not.toContain("$2b$12$R9h/cIPz0gi");
    expect(serialized).not.toContain(scryptHash);
  });

  it("reports seed files with obvious dummy emails at lower severity (LOW)", () => {
    const seedSql = [
      "INSERT INTO users (id, email, password_hash) VALUES",
      "  (1, 'testuser1@example.com', '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW'),",
      "  (2, 'demo@example.org', '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHR2YWx1ZQ$R9h7cIPz0giURNNX3kh2OPST9PgBkqquzi');",
    ].join("\n");

    const sqlSeedFindings = runUserDumpRules([
      { filename: "db/seeds/users.sql", patch: toAddedPatch(seedSql) },
    ]);
    expect(sqlSeedFindings).toHaveLength(1);
    expect(sqlSeedFindings[0]!.severity).toBe("LOW");
    expect(JSON.stringify(sqlSeedFindings[0])).not.toContain("testuser1@example.com");
    expect(JSON.stringify(sqlSeedFindings[0])).not.toContain("demo@example.org");

    const seedCsv = [
      "email,password_hash",
      "seed@test.com,$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
    ].join("\n");
    const csvSeedFindings = runUserDumpRules([
      { filename: "fixtures/demo-users.csv", patch: toAddedPatch(seedCsv) },
    ]);
    expect(csvSeedFindings).toHaveLength(1);
    expect(csvSeedFindings[0]!.severity).toBe("LOW");
    expect(JSON.stringify(csvSeedFindings[0])).not.toContain("seed@test.com");
  });

  it("ignores non-hash SQL/CSV fixtures, supports disable controls, and produces zero findings on safe corpus", () => {
    expect(
      runUserDumpRules([
        {
          filename: "migrations/001.sql",
          patch: toAddedPatch(readFixture("user-dump-sql.safe.txt")),
        },
        {
          filename: "exports/users.csv",
          patch: toAddedPatch(readFixture("user-dump-csv.safe.csv")),
        },
      ]),
    ).toEqual([]);

    const vulnSql = {
      filename: "dump.txt",
      patch: toAddedPatch(readFixture("user-dump-sql.vulnerable.txt")),
    };
    expect(runUserDumpRules([vulnSql], { enabled: false })).toEqual([]);
    expect(
      runUserDumpRules([vulnSql], {
        disabledRules: [USER_DUMP_RULE_IDS.SQL_PASSWORD_HASHES],
      }),
    ).toEqual([]);

    expect(
      resolveUserDumpRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ userDumpRulesEnabled: false })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveUserDumpRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ rules: { userDumps: false } })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveUserDumpRuleOptions(
        parseSecureFlowConfig(
          JSON.stringify({
            rules: { disabledRules: [USER_DUMP_RULE_IDS.CSV_PASSWORD_HASHES] },
          }),
        ),
      ).disabledRules,
    ).toContain(USER_DUMP_RULE_IDS.CSV_PASSWORD_HASHES);

    expect(runUserDumpRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
