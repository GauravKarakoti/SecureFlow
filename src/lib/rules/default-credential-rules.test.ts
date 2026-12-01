import { describe, it, expect } from "vitest";
import {
  DEFAULT_CREDENTIAL_RULE_IDS,
  classifyCredentialTargetFile,
  runDefaultCredentialRules,
} from "./default-credential-rules";
import { runDeterministicPrecheck } from "@/lib/armor/precheck";
import {
  parseSecureFlowConfig,
  resolveDefaultCredentialRuleOptions,
} from "@/lib/scanner/gate-config";

describe("default & weak credential rules (#2165)", () => {
  it("classifies compose, seed, ci, config, example, and test files accurately", () => {
    expect(classifyCredentialTargetFile("docker-compose.yml")).toBe("compose");
    expect(classifyCredentialTargetFile("deploy/compose.prod.yaml")).toBe("compose");
    expect(classifyCredentialTargetFile("prisma/seed.ts")).toBe("seed");
    expect(classifyCredentialTargetFile("db/seed.sql")).toBe("seed");
    expect(classifyCredentialTargetFile(".github/workflows/deploy.yml")).toBe("ci");
    expect(classifyCredentialTargetFile(".gitlab-ci.yml")).toBe("ci");
    expect(classifyCredentialTargetFile("config/production.json")).toBe("config");
    expect(classifyCredentialTargetFile(".env.production")).toBe("config");
    expect(classifyCredentialTargetFile(".env.example")).toBe("example");
    expect(classifyCredentialTargetFile("config/settings.example.json")).toBe("example");
    expect(classifyCredentialTargetFile("tests/auth.test.ts")).toBe("test");
  });

  it("flags admin/admin in Docker Compose and ignores .env.example placeholders", () => {
    const findings = runDefaultCredentialRules([
      {
        filename: "docker-compose.yml",
        patch: [
          "@@ -1,0 +1,6 @@",
          "+services:",
          "+  db:",
          "+    environment:",
          "+      POSTGRES_USER: admin",
          "+      POSTGRES_PASSWORD: admin",
          "+      SAFE_PASS: ${DB_PASSWORD}",
        ].join("\n"),
      },
      {
        filename: ".env.example",
        patch: [
          "@@ -1,0 +1,4 @@",
          "+POSTGRES_USER=your_username",
          "+POSTGRES_PASSWORD=changeme",
          "+JWT_SECRET=${JWT_SECRET}",
          "+ADMIN_PASSWORD=replace_me",
        ].join("\n"),
      },
    ]);

    const composeFindings = findings.filter((f) => f.fileLocation === "docker-compose.yml");
    const exampleFindings = findings.filter((f) => f.fileLocation === ".env.example");

    expect(composeFindings.length).toBeGreaterThanOrEqual(1);
    expect(composeFindings[0]?.matchedSignatures).toContain(
      DEFAULT_CREDENTIAL_RULE_IDS.DEFAULT_CREDENTIAL_PAIR,
    );
    expect(composeFindings[0]?.remediation).toMatch(/environment variables|secret manager/i);
    expect(exampleFindings).toHaveLength(0);
  });

  it("flags inline admin/admin and default connection URIs in compose files", () => {
    const findings = runDefaultCredentialRules([
      {
        filename: "compose.yaml",
        patch: [
          "@@ -1,0 +1,3 @@",
          "+services:",
          "+  api:",
          '+    command: ["--auth=admin/admin", "postgres://postgres:postgres@db:5432/app"]',
        ].join("\n"),
      },
    ]);

    expect(findings.length).toBeGreaterThanOrEqual(1);
    expect(findings[0]?.matchedSignatures).toContain(
      DEFAULT_CREDENTIAL_RULE_IDS.DEFAULT_CREDENTIAL_PAIR,
    );
  });

  it("flags default/weak credentials in TS and SQL seed scripts", () => {
    const findings = runDefaultCredentialRules([
      {
        filename: "prisma/seed.ts",
        patch: [
          "@@ -1,0 +1,4 @@",
          "+await prisma.user.create({",
          '+  data: { username: "admin", password: "password123" },',
          "+});",
        ].join("\n"),
      },
      {
        filename: "db/seed.sql",
        patch: [
          "@@ -1,0 +1,2 @@",
          "+INSERT INTO users (username, password) VALUES ('admin', 'admin');",
        ].join("\n"),
      },
    ]);

    expect(findings.some((f) => f.fileLocation === "prisma/seed.ts")).toBe(true);
    expect(findings.some((f) => f.fileLocation === "db/seed.sql")).toBe(true);
  });

  it("flags weak literals in config and CI files while ignoring secret substitutions", () => {
    const findings = runDefaultCredentialRules([
      {
        filename: "config/production.json",
        patch: [
          "@@ -1,0 +1,4 @@",
          "+{",
          '+  "jwtSecret": "secret123",',
          '+  "dbPassword": "${DB_PASSWORD}"',
          "+}",
        ].join("\n"),
      },
      {
        filename: ".github/workflows/deploy.yml",
        patch: [
          "@@ -1,0 +1,5 @@",
          "+env:",
          "+  ADMIN_PASSWORD: password123",
          "+  REAL_SECRET: ${{ secrets.REAL_SECRET }}",
        ].join("\n"),
      },
    ]);

    expect(findings.filter((f) => f.fileLocation === "config/production.json")).toHaveLength(1);
    expect(findings.filter((f) => f.fileLocation === ".github/workflows/deploy.yml")).toHaveLength(
      1,
    );
  });

  it("skips test files unless the literal is also used in a production-looking file", () => {
    const isolatedTest = runDefaultCredentialRules([
      {
        filename: "tests/seed.test.ts",
        patch: '@@ -1,0 +1,1 @@\n+const password = "password123";\n',
      },
    ]);
    expect(isolatedTest).toHaveLength(0);

    const sharedWithProd = runDefaultCredentialRules([
      {
        filename: "tests/seed.test.ts",
        patch: '@@ -1,0 +1,1 @@\n+const password = "password123";\n',
      },
      {
        filename: "config/prod.yml",
        patch: "@@ -1,0 +1,1 @@\n+dbPassword: password123\n",
      },
    ]);
    expect(sharedWithProd.some((f) => f.fileLocation === "config/prod.yml")).toBe(true);
    expect(sharedWithProd.some((f) => f.fileLocation === "tests/seed.test.ts")).toBe(true);
  });

  it("avoids duplicating findings already caught by the secret pre-scanner", () => {
    const files = [
      {
        filename: "config/app.yml",
        patch: [
          "@@ -1,0 +1,2 @@",
          '+apiPassword: "S3cr3tPr0dPassword9876!@#"',
          "+adminPassword: admin",
        ].join("\n"),
      },
    ];

    const precheckFindings = runDeterministicPrecheck(files);
    expect(precheckFindings).toHaveLength(1);
    expect(precheckFindings[0]?.lineStart).toBe(1);

    const defaultFindings = runDefaultCredentialRules(files, { precheckFindings });
    expect(defaultFindings).toHaveLength(1);
    expect(defaultFindings[0]?.lineStart).toBe(2);
    expect(
      defaultFindings.some(
        (df) =>
          df.fileLocation === precheckFindings[0]?.fileLocation &&
          df.lineStart === precheckFindings[0]?.lineStart,
      ),
    ).toBe(false);
  });

  it("respects .secureflow.json disable configuration and per-rule disabling", () => {
    const disabledAll = parseSecureFlowConfig(
      JSON.stringify({ rules: { defaultCredentials: false } }),
    );
    const optsAll = resolveDefaultCredentialRuleOptions(disabledAll);
    expect(optsAll.enabled).toBe(false);
    expect(
      runDefaultCredentialRules(
        [{ filename: "docker-compose.yml", patch: "@@ -1,0 +1,1 @@\n+PASS=admin123\n" }],
        optsAll,
      ),
    ).toHaveLength(0);

    const disabledWeak = parseSecureFlowConfig(
      JSON.stringify({ disabledRules: [DEFAULT_CREDENTIAL_RULE_IDS.WEAK_DEFAULT_PASSWORD] }),
    );
    const optsWeak = resolveDefaultCredentialRuleOptions(disabledWeak);
    expect(
      runDefaultCredentialRules(
        [
          {
            filename: "docker-compose.yml",
            patch: "@@ -1,0 +1,2 @@\n+PASS=password123\n+AUTH=admin/admin\n",
          },
        ],
        optsWeak,
      ).map((f) => f.lineStart),
    ).toEqual([2]);
  });
});
