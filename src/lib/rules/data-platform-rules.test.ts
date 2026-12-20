import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import { runClientEnvSecurityRules } from "./client-env-rules";
import {
  DATA_PLATFORM_RULE_IDS,
  isSupabaseAnonJwt,
  isSupabaseServiceRoleJwt,
  runDataPlatformRules,
} from "./data-platform-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

function makeJwt(payloadObj: Record<string, unknown>, sig = "SyntheticSigValue99887766"): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  return `${header}.${payload}.${sig}`;
}

describe("Data Platform & Analytics Credential Rules (#2991)", () => {
  it("flags all 7 data platforms with HIGH severity, platform remediation, and masked values", () => {
    const dbxPat = ["dapi", "0123456789abcdef0123456789abcdef", "2"].join("");
    const dbxPatTok = `${["dapi", "0123456789abcdef0123456789abcdef"].join("")}-2`;
    const snowPwd = ["Snow", "BulkPass", "9988!"].join("");
    const esKey = Buffer.from("es_key_id_1234:es_secret_value_99887766").toString("base64");
    const kafkaPass = ["Kafka", "Sasl", "Secret", "9988!"].join("");
    const atlasPriv = ["atlas", "99887766", "5544", "3322", "1100", "aabbccddeeff"].join("-");
    const pscaleTok = ["pscale", "tkn", "ProdServiceToken9988776655"].join("_");
    const pscalePw = ["pscale", "pw", "BranchPasswordValue998877"].join("_");
    const supabaseServiceJwt = makeJwt({
      iss: "supabase",
      ref: "myproj",
      role: "service_role",
      iat: 1700000000,
    });
    const supabaseSecret = ["sb", "secret", "ProdSupabaseSecret9988776655"].join("_");

    const cases = [
      {
        platform: "Databricks",
        ruleId: DATA_PLATFORM_RULE_IDS.DATABRICKS_TOKEN,
        filename: "scripts/ingest.py",
        code: `DATABRICKS_TOKEN = "${dbxPatTok}"`,
        secret: dbxPatTok,
        remediationKeyword: "OAuth",
      },
      {
        platform: "Snowflake JDBC",
        ruleId: DATA_PLATFORM_RULE_IDS.SNOWFLAKE_CREDENTIALS,
        filename: "src/db/warehouse.ts",
        code: `const url = "jdbc:snowflake://org.snowflakecomputing.com/?user=etl&password=${snowPwd}&warehouse=BI";`,
        secret: snowPwd,
        remediationKeyword: "SNOWFLAKE_JWT",
      },
      {
        platform: "Elasticsearch ApiKey",
        ruleId: DATA_PLATFORM_RULE_IDS.ELASTICSEARCH_KEY,
        filename: "src/search/client.ts",
        code: `headers: { Authorization: "ApiKey ${esKey}" }`,
        secret: esKey,
        remediationKeyword: "/_security/api_key",
      },
      {
        platform: "Kafka SASL JAAS",
        ruleId: DATA_PLATFORM_RULE_IDS.KAFKA_SASL_CREDENTIALS,
        filename: "config/kafka.properties",
        code: `sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="etl-consumer" password="${kafkaPass}";`,
        secret: kafkaPass,
        remediationKeyword: "OAUTHBEARER",
      },
      {
        platform: "MongoDB Atlas curl",
        ruleId: DATA_PLATFORM_RULE_IDS.MONGODB_ATLAS_KEY,
        filename: "scripts/atlas-backup.sh",
        code: `curl --digest -u "abcd1234:${atlasPriv}" https://cloud.mongodb.com/api/atlas/v2/groups`,
        secret: atlasPriv,
        remediationKeyword: "Access Manager",
      },
      {
        platform: "PlanetScale Token",
        ruleId: DATA_PLATFORM_RULE_IDS.PLANETSCALE_TOKEN,
        filename: ".env.prod",
        code: `PLANETSCALE_TOKEN=${pscaleTok}`,
        secret: pscaleTok,
        remediationKeyword: "PlanetScale Dashboard",
      },
      {
        platform: "PlanetScale Connection URI",
        ruleId: DATA_PLATFORM_RULE_IDS.PLANETSCALE_TOKEN,
        filename: ".env.prod",
        code: `DATABASE_URL="mysql://user123:${pscalePw}@aws.connect.psdb.cloud/prod?sslaccept=strict"`,
        secret: pscalePw,
        remediationKeyword: "PlanetScale",
      },
      {
        platform: "Supabase Service Role JWT",
        ruleId: DATA_PLATFORM_RULE_IDS.SUPABASE_SERVICE_ROLE_JWT,
        filename: "src/lib/supabaseAdmin.ts",
        code: `const key = "${supabaseServiceJwt}";`,
        secret: supabaseServiceJwt,
        remediationKeyword: "Row Level Security",
      },
      {
        platform: "Supabase Secret Key",
        ruleId: DATA_PLATFORM_RULE_IDS.SUPABASE_SERVICE_ROLE_JWT,
        filename: ".env.server",
        code: `SUPABASE_KEY="${supabaseSecret}"`,
        secret: supabaseSecret,
        remediationKeyword: "service_role",
      },
    ];

    expect(dbxPat.length).toBeGreaterThan(24);
    expect(isSupabaseServiceRoleJwt(supabaseServiceJwt)).toBe(true);

    for (const c of cases) {
      const findings = runDataPlatformRules([
        { filename: c.filename, patch: toAddedPatch(c.code) },
      ]);
      expect(findings, c.platform).toHaveLength(1);
      const f = findings[0]!;
      expect(f.severity, c.platform).toBe("HIGH");
      expect(f.matchedSignatures, c.platform).toContain(c.ruleId);
      expect(f.remediation ?? "", c.platform).toContain(c.remediationKeyword);
      expect(f.description, c.platform).toContain(c.remediationKeyword);
      expect(JSON.stringify(f), c.platform).not.toContain(c.secret);

      const masked = maskFindingText(c.code);
      expect(masked, c.platform).not.toContain(c.secret);
      expect(masked, c.platform).toContain(REDACTION_PLACEHOLDER);
    }

    expect(scrubCredentials(`leaked ${dbxPatTok} ${pscaleTok} ${supabaseSecret}`)).not.toContain(
      pscaleTok,
    );
  });

  it("recognises Supabase anon JWTs as public and never flags them (even under NEXT_PUBLIC_)", () => {
    const anonJwt = makeJwt({
      iss: "supabase",
      ref: "myproj",
      role: "anon",
      iat: 1700000000,
    });
    expect(isSupabaseAnonJwt(anonJwt)).toBe(true);
    expect(isSupabaseServiceRoleJwt(anonJwt)).toBe(false);

    const safeSupabaseFiles = [
      {
        filename: "src/lib/supabaseClient.ts",
        patch: toAddedPatch(`export const SUPABASE_ANON_KEY = "${anonJwt}";`),
      },
      {
        filename: ".env.local",
        patch: toAddedPatch(
          [
            `NEXT_PUBLIC_SUPABASE_URL=https://myproj.supabase.co`,
            `NEXT_PUBLIC_SUPABASE_ANON_KEY=${anonJwt}`,
            `SUPABASE_SERVICE_ROLE_KEY=${anonJwt}`,
            `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=sb_publishable_demo_public_1234567890`,
          ].join("\n"),
        ),
      },
    ];

    expect(runDataPlatformRules(safeSupabaseFiles)).toEqual([]);
    expect(runClientEnvSecurityRules(safeSupabaseFiles)).toEqual([]);
  });

  it("flags all 7 rules on vulnerable disk fixture and ignores negative fixture and safe patterns", () => {
    const vuln = readFixture("data-platforms.vulnerable.env");
    const safe = readFixture("data-platforms.safe.env");

    const vulnFindings = runDataPlatformRules([
      { filename: ".env.production", patch: toAddedPatch(vuln) },
    ]);
    const ruleIds = new Set(vulnFindings.flatMap((f) => f.matchedSignatures ?? []));
    for (const id of Object.values(DATA_PLATFORM_RULE_IDS)) {
      expect(ruleIds.has(id), `Expected ${id} in vulnerable fixture`).toBe(true);
    }
    expect(vulnFindings.every((f) => f.severity === "HIGH")).toBe(true);

    expect(
      runDataPlatformRules([
        { filename: ".env.example", patch: toAddedPatch(safe) },
        {
          filename: ".databrickscfg",
          patch: toAddedPatch(
            "[DEFAULT]\nhost = https://adb.example\ntoken = <DATABRICKS_TOKEN>\n",
          ),
        },
        {
          filename: "src/lib/app.ts",
          patch: toAddedPatch(`const requestId = "550e8400-e29b-41d4-a716-446655440000";\n`),
        },
      ]),
    ).toEqual([]);
  });

  it("respects disable configuration and produces zero false positives across safe corpus", () => {
    const vuln = readFixture("data-platforms.vulnerable.env");
    expect(
      runDataPlatformRules([{ filename: ".env", patch: toAddedPatch(vuln) }], { enabled: false }),
    ).toEqual([]);

    const disabledOne = runDataPlatformRules([{ filename: ".env", patch: toAddedPatch(vuln) }], {
      disabledRules: [DATA_PLATFORM_RULE_IDS.DATABRICKS_TOKEN],
    });
    expect(
      disabledOne.some((f) =>
        f.matchedSignatures?.includes(DATA_PLATFORM_RULE_IDS.DATABRICKS_TOKEN),
      ),
    ).toBe(false);

    expect(runDataPlatformRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
