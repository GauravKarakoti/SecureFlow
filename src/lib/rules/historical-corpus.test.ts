import { describe, expect, it } from "vitest";
import {
  anonymizeFilename,
  anonymizeHistoricalDiff,
  DEFAULT_HISTORICAL_CORPUS_PATH,
  loadHistoricalCorpus,
  validateHistoricalCorpus,
  type HistoricalDiffSample,
} from "./historical-corpus";

describe("Historical rule regression corpus (#3274)", () => {
  it("contains only opt-in or synthetic redacted samples with zero live secrets or PII", () => {
    const samples = loadHistoricalCorpus(DEFAULT_HISTORICAL_CORPUS_PATH);
    expect(samples.length).toBeGreaterThanOrEqual(20);

    const validation = validateHistoricalCorpus(samples);
    expect(validation.valid).toBe(true);
    expect(validation.violations).toEqual([]);

    for (const sample of samples) {
      expect(["synthetic", "opt-in-redacted"]).toContain(sample.origin);
      expect(sample.optInConfirmed).toBe(true);
      expect(sample.redacted).toBe(true);
    }
  });

  it("refuses historical diff ingestion when optIn is not explicitly confirmed", () => {
    expect(() =>
      anonymizeHistoricalDiff({
        id: "hist-no-optin",
        filename: "acme-corp/private-api/src/index.ts",
        patch: "+const x = 1;",
        category: "typescript",
        language: "typescript",
        description: "Sample diff",
        origin: "opt-in-redacted",
        optIn: false,
      }),
    ).toThrow(/optIn/i);
  });

  it("anonymizes file paths and redacts live credentials, URL passwords, IPs, and emails", () => {
    const sample = anonymizeHistoricalDiff({
      id: "hist-optin-scrub",
      filename: "my-private-org/billing-service/src/config/db.ts",
      patch: [
        "+// Contact dev-secret-owner@privatecompany.io at 10.24.8.15",
        "+const db = 'postgres://admin:S3cr3tP@ssw0rd!@db.internal:5432/prod';",
        `+const gh = '${"ghp_" + "A9kLmNpQrStUvWxYz1234567890AbCdEfGh"}';`,
      ].join("\n"),
      category: "express",
      language: "typescript",
      description: "Historical DB config from acme@privatecompany.io",
      origin: "opt-in-redacted",
      optIn: true,
    });

    expect(sample.filename).toBe("repos/express/config/db.ts");
    expect(sample.filename).not.toContain("my-private-org");
    expect(sample.filename).not.toContain("billing-service");
    expect(sample.patch).not.toContain("10.24.8.15");
    expect(sample.patch).not.toContain("S3cr3tP@ssw0rd!");
    expect(sample.patch).not.toContain("ghp_");
    expect(sample.patch).not.toContain("privatecompany.io");
    expect(sample.description).not.toContain("privatecompany.io");
    expect(sample.redacted).toBe(true);
    expect(sample.optInConfirmed).toBe(true);
  });

  it("flags corpus entries violating privacy, redaction, or uniqueness rules", () => {
    const badSamples: HistoricalDiffSample[] = [
      {
        id: "bad-1",
        origin: "opt-in-redacted",
        optInConfirmed: false,
        redacted: false,
        category: "typescript",
        language: "typescript",
        description: "Leaks private@corp-domain.io and key",
        filename: "repos/typescript/app.ts",
        patch: `+const token = "${"ghp_" + "Zx9YwVuTsRqPoNmLkJiHgFeDcBa0987654321"}"; // 192.168.10.22`,
      },
      {
        id: "bad-1",
        origin: "synthetic",
        optInConfirmed: true,
        redacted: true,
        category: "typescript",
        language: "typescript",
        description: "Duplicate id",
        filename: "repos/typescript/other.ts",
        patch: "+const ok = true;",
      },
    ];

    const result = validateHistoricalCorpus(badSamples);
    expect(result.valid).toBe(false);
    expect(result.violations.some((v) => v.includes("optInConfirmed"))).toBe(true);
    expect(result.violations.some((v) => v.includes("redacted"))).toBe(true);
    expect(result.violations.some((v) => v.includes("unredacted secret"))).toBe(true);
    expect(result.violations.some((v) => v.includes("private IP"))).toBe(true);
    expect(result.violations.some((v) => v.includes("email domain"))).toBe(true);
    expect(result.violations.some((v) => v.includes("Duplicate corpus sample id"))).toBe(true);
  });

  it("preserves workflow basename cleanly when anonymizing workflow filenames", () => {
    expect(anonymizeFilename(".github/workflows/deploy-prod.yml", "ci")).toBe(
      ".github/workflows/deploy-prod.yml",
    );
  });
});
