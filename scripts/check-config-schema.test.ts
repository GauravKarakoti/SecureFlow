import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import Ajv from "ajv";
import { afterEach, describe, expect, it } from "vitest";
import {
  generateSecureFlowJsonSchema,
  secureFlowConfigSchema,
} from "../packages/cli/src/contracts/index";
import { generateSecureFlowJson } from "../packages/cli/src/init-config";
import { checkConfigSchema } from "./check-config-schema";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-schema-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("checkConfigSchema", () => {
  it("verifies public/schema.json in the repository is in sync with secureFlowConfigSchema", () => {
    const result = checkConfigSchema(process.cwd());
    expect(result.ok).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("fails when public/schema.json is out of date and repairs it with write: true", () => {
    const tmpDir = createTempDir();
    const publicDir = path.join(tmpDir, "public");
    fs.mkdirSync(publicDir, { recursive: true });
    fs.writeFileSync(path.join(publicDir, "schema.json"), '{"stale": true}\n', "utf8");

    const staleResult = checkConfigSchema(tmpDir);
    expect(staleResult.ok).toBe(false);
    expect(staleResult.errors[0]).toContain("out of date");

    const fixedResult = checkConfigSchema(tmpDir, { write: true });
    expect(fixedResult.ok).toBe(true);
    expect(fixedResult.errors).toEqual([]);
    expect(checkConfigSchema(tmpDir).ok).toBe(true);
  });

  it("treats CRLF-encoded schema.json identically to LF", () => {
    const tmpDir = createTempDir();
    const publicDir = path.join(tmpDir, "public");
    fs.mkdirSync(publicDir, { recursive: true });
    const expected = checkConfigSchema(process.cwd()).expectedText;
    fs.writeFileSync(path.join(publicDir, "schema.json"), expected.replace(/\n/g, "\r\n"), "utf8");

    const crlfResult = checkConfigSchema(tmpDir);
    expect(crlfResult.ok).toBe(true);
    expect(crlfResult.errors).toEqual([]);
  });

  it("fails when public/schema.json is missing", () => {
    const tmpDir = createTempDir();
    const missingResult = checkConfigSchema(tmpDir);
    expect(missingResult.ok).toBe(false);
    expect(missingResult.errors[0]).toContain("Missing");
  });
});

describe("generated .secureflow.json JSON Schema validation", () => {
  const schema = generateSecureFlowJsonSchema();
  const ajv = new Ajv({ allErrors: true, strict: false });
  const validate = ajv.compile(schema);

  it("accepts minimal, full, root repo, and generated default configs", () => {
    const repoRootConfig = JSON.parse(
      fs.readFileSync(path.join(process.cwd(), ".secureflow.json"), "utf8"),
    ) as unknown;

    const generatedDefault = JSON.parse(generateSecureFlowJson({ blockOn: "HIGH" })) as unknown;

    const minimalConfig = {
      $schema: "https://secure-flow-six.vercel.app/schema.json",
      gate: {
        blockOn: "HIGH",
      },
    };

    const fullConfig = {
      $schema: "./public/schema.json",
      $comment: "Full configuration sample",
      gate: {
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
        overrides: [{ type: "SECRET", blockAt: "LOW" }],
        paths: [{ glob: "infra/**", blockOn: "HIGH" }],
        policyScopes: [
          { paths: ["src/api/**"], enable: ["sql-injection"], disable: ["debug-log"] },
        ],
      },
      rules: [
        {
          id: "no-internal-token",
          pattern: "sf_live_[A-Za-z0-9]{24}",
          globs: ["src/**/*.ts"],
          severity: "CRITICAL",
          message: "Internal token detected",
          helpUrl: "https://docs.example.com/tokens",
          guidance: "Load tokens from secrets manager.",
        },
      ],
      ignore: {
        includeDefaults: true,
        forceInclude: ["dist/critical.js"],
      },
      scanner: {
        timeoutBudget: 120,
        requestTimeout: 30,
        contextLines: 8,
        verifyCritical: true,
        maxVerificationCalls: 5,
      },
      skipDrafts: true,
      skipAuthors: ["dependabot[bot]"],
      minCommentConfidence: "MEDIUM",
      filterBlocking: true,
      postMergeScan: false,
      presets: ["owasp-top-10"],
    };

    for (const sample of [minimalConfig, fullConfig, repoRootConfig, generatedDefault]) {
      const ajvOk = validate(sample);
      expect(ajvOk, JSON.stringify(validate.errors)).toBe(true);
      expect(secureFlowConfigSchema.safeParse(sample).success).toBe(true);
    }
  });

  it("rejects invalid root keys, gate typos, invalid severities, and out-of-range values", () => {
    const invalidSamples: Array<{ label: string; config: unknown }> = [
      {
        label: "root key typo",
        config: { gatte: { blockOn: "HIGH" } },
      },
      {
        label: "gate key typo",
        config: { gate: { blckOn: "HIGH" } },
      },
      {
        label: "invalid severity level",
        config: { gate: { blockOn: "SUPER_CRITICAL" } },
      },
      {
        label: "missing required paths in policyScopes",
        config: { policyScopes: [{ enable: ["secrets"] }] },
      },
      {
        label: "zero timeoutBudget",
        config: { timeoutBudget: 0 },
      },
      {
        label: "unknown key inside custom rule",
        config: {
          rules: [
            {
              id: "r1",
              pattern: "foo",
              severity: "HIGH",
              message: "msg",
              unknownRuleKey: true,
            },
          ],
        },
      },
      {
        label: "contextLines above max 20",
        config: { contextLines: 25 },
      },
    ];

    for (const { label, config } of invalidSamples) {
      expect(validate(config), `Ajv should reject: ${label}`).toBe(false);
      expect(secureFlowConfigSchema.safeParse(config).success, `Zod should reject: ${label}`).toBe(
        false,
      );
    }
  });
});
