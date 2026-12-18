import { gunzipSync } from "node:zlib";
import { describe, it, expect, vi } from "vitest";
import {
  buildSarifDocument,
  encodeSarif,
  FINGERPRINT_KEY,
  isValidCommitSha,
  MAX_RESULTS,
  MAX_SARIF_GZIP_BYTES,
  MAX_SARIF_JSON_BYTES,
  pullRequestRef,
  uploadSarifAnalysis,
  validateSarifDocumentSchema,
  type CodeScanningFinding,
} from "./code-scanning";
import { validateSarifAgainstOfficialSchema } from "./sarif-schema";

const SHA = "a".repeat(40);

function finding(overrides: Partial<CodeScanningFinding> = {}): CodeScanningFinding {
  return {
    type: "SECRET",
    severity: "CRITICAL",
    fileLocation: "src/config.ts",
    lineStart: 12,
    lineEnd: 12,
    description: "Hardcoded API key",
    fingerprint: "fp-1",
    ...overrides,
  };
}

/** Decode what actually went over the wire, rather than trusting the builder twice. */
function decodeSarif(encoded: string): any {
  return JSON.parse(gunzipSync(Buffer.from(encoded, "base64")).toString("utf8"));
}

function clientResolving(data: unknown = { id: "sarif-1", url: "https://api.github.com/x" }) {
  return { request: vi.fn().mockResolvedValue({ data }) };
}

function clientRejecting(status: number) {
  return { request: vi.fn().mockRejectedValue(Object.assign(new Error("boom"), { status })) };
}

describe("buildSarifDocument", () => {
  it("carries the finding's own fingerprint as partialFingerprints", () => {
    const doc = buildSarifDocument([finding({ fingerprint: "abc123" })]);

    // Without this GitHub re-opens a moved finding as a new alert and the
    // triage a developer did on it is lost.
    expect(doc.runs[0].results[0].partialFingerprints).toEqual({
      [FINGERPRINT_KEY]: "abc123",
    });
  });

  it("omits partialFingerprints rather than sending an empty one", () => {
    const doc = buildSarifDocument([finding({ fingerprint: null })]);

    expect(doc.runs[0].results[0].partialFingerprints).toBeUndefined();
  });

  it("keeps a distinct fingerprint per finding", () => {
    const doc = buildSarifDocument([
      finding({ fingerprint: "one" }),
      finding({ fingerprint: "two", severity: "HIGH" }),
    ]);

    const fingerprints = doc.runs[0].results.map((r) => r.partialFingerprints?.[FINGERPRINT_KEY]);
    expect(fingerprints).toEqual(["one", "two"]);
  });

  it("maps severity onto SARIF levels and GitHub's security-severity", () => {
    const doc = buildSarifDocument([
      finding({ severity: "CRITICAL" }),
      finding({ severity: "HIGH", fingerprint: "fp-high" }),
      finding({ severity: "MEDIUM", fingerprint: "fp-med" }),
      finding({ severity: "LOW", fingerprint: "fp-low" }),
    ]);

    expect(doc.runs[0].results.map((r) => r.level)).toEqual(["error", "error", "warning", "note"]);
    expect(doc.runs[0].tool.driver.rules.map((r) => r.properties["security-severity"])).toEqual([
      "9.5",
      "8.0",
      "5.5",
      "3.0",
    ]);
  });

  it("maps masked codeSnippet and policyName onto the SARIF result (#2353)", () => {
    const rawSecret = "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB";
    const doc = buildSarifDocument([
      finding({
        codeSnippet: `const token = "${rawSecret}";`,
        policyName: "No Hardcoded Secrets",
      }),
    ]);

    const result = doc.runs[0].results[0];
    expect(result.locations[0].physicalLocation.region?.snippet?.text).toContain(
      "[REDACTED_BY_THE_PROFESSOR]",
    );
    expect(result.locations[0].physicalLocation.region?.snippet?.text).not.toContain(rawSecret);
    expect(result.properties).toEqual({ policy: "No Hardcoded Secrets" });
  });

  it("validates against the SARIF 2.1.0 schema and keeps fingerprints stable across rescans (#2353)", () => {
    const first = buildSarifDocument([
      finding({
        severity: "HIGH",
        codeSnippet: "eval(input)",
        policyName: "No Eval",
        fingerprint: "stable-fp-1",
      }),
    ]);
    const second = buildSarifDocument([
      finding({
        severity: "HIGH",
        codeSnippet: "eval(input)",
        policyName: "No Eval",
        fingerprint: "stable-fp-1",
      }),
    ]);

    expect(validateSarifDocumentSchema(first)).toEqual({ valid: true, errors: [] });
    expect(validateSarifDocumentSchema(buildSarifDocument([]))).toEqual({
      valid: true,
      errors: [],
    });
    expect(first.runs[0].results[0].partialFingerprints).toEqual(
      second.runs[0].results[0].partialFingerprints,
    );
  });

  it("orders results most severe first", () => {
    const doc = buildSarifDocument([
      finding({ severity: "LOW", fingerprint: "low" }),
      finding({ severity: "CRITICAL", fingerprint: "critical" }),
      finding({ severity: "MEDIUM", fingerprint: "medium" }),
    ]);

    expect(doc.runs[0].results.map((r) => r.partialFingerprints?.[FINGERPRINT_KEY])).toEqual([
      "critical",
      "medium",
      "low",
    ]);
  });

  it("caps results at the documented ceiling, keeping the most severe", () => {
    const many = [
      ...Array.from({ length: MAX_RESULTS }, () => finding({ severity: "LOW" })),
      finding({ severity: "CRITICAL", fingerprint: "keep-me" }),
    ];

    const doc = buildSarifDocument(many);

    expect(doc.runs[0].results).toHaveLength(MAX_RESULTS);
    expect(doc.runs[0].results[0].partialFingerprints?.[FINGERPRINT_KEY]).toBe("keep-me");
  });

  it("masks secret tokens in finding message text", () => {
    const rawSecret = "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB";
    const doc = buildSarifDocument([
      finding({
        description: `Hardcoded GitHub token ${rawSecret} found in configuration`,
      }),
    ]);

    const message = doc.runs[0].results[0].message.text;
    expect(message).not.toContain(rawSecret);
    expect(message).toContain("[REDACTED_BY_THE_PROFESSOR]");
  });

  it("emits a valid empty run when everything is fixed", () => {
    const doc = buildSarifDocument([]);

    // An empty run is how GitHub closes alerts that no longer reproduce.
    expect(doc.version).toBe("2.1.0");
    expect(doc.runs[0].results).toEqual([]);
    expect(doc.runs[0].tool.driver.name).toBe("SecureFlow");
  });

  it("normalises Windows separators and ./ prefixes in the artifact path", () => {
    const doc = buildSarifDocument([finding({ fileLocation: ".\\src\\lib\\config.ts" })]);

    expect(doc.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      "src/lib/config.ts",
    );
  });

  it("omits the region when the scanner could not place the finding", () => {
    const doc = buildSarifDocument([finding({ lineStart: null, lineEnd: null })]);

    // GitHub rejects a region without a valid startLine, and pointing an
    // unplaced finding at line 1 would misreport where the problem is.
    expect(doc.runs[0].results[0].locations[0].physicalLocation.region).toBeUndefined();
  });

  it("drops an end line that precedes the start line", () => {
    const doc = buildSarifDocument([finding({ lineStart: 20, lineEnd: 5 })]);

    expect(doc.runs[0].results[0].locations[0].physicalLocation.region).toEqual({ startLine: 20 });
  });

  it("prefers the AI explanation for the alert message", () => {
    const doc = buildSarifDocument([
      finding({ explanation: "This leaks a production key.", description: "Hardcoded API key" }),
    ]);

    expect(doc.runs[0].results[0].message.text).toBe("This leaks a production key.");
  });

  it("falls back to a readable message when a finding carries no text", () => {
    const doc = buildSarifDocument([
      finding({ explanation: null, description: null, remediation: null }),
    ]);

    expect(doc.runs[0].results[0].message.text).toMatch(/SecureFlow flagged a secret finding/i);
  });

  it("reuses one rule per category and severity pair", () => {
    const doc = buildSarifDocument([
      finding({ severity: "CRITICAL" }),
      finding({ severity: "CRITICAL" }),
    ]);

    expect(doc.runs[0].tool.driver.rules).toHaveLength(1);
    expect(doc.runs[0].results.every((r) => r.ruleIndex === 0)).toBe(true);
    expect(doc.runs[0].results[0].ruleId).toBe(doc.runs[0].tool.driver.rules[0].id);
  });

  it("files an unrecognised finding type under OTHER rather than dropping it", () => {
    const doc = buildSarifDocument([finding({ type: "SOMETHING_NEW" })]);

    expect(doc.runs[0].results).toHaveLength(1);
    expect(doc.runs[0].tool.driver.rules[0].id).toContain("other");
  });
});

describe("encodeSarif", () => {
  it("gzips then Base64-encodes, which is what the endpoint requires", () => {
    const doc = buildSarifDocument([finding()]);

    const encoded = encodeSarif(doc);

    expect(encoded).toMatch(/^[A-Za-z0-9+/]+=*$/);
    expect(decodeSarif(encoded)).toEqual(doc);
  });
});

describe("uploadSarifAnalysis", () => {
  it("posts the repository, commit, ref and encoded payload GitHub expects", async () => {
    const client = clientResolving();
    const document = buildSarifDocument([finding({ fingerprint: "wire-check" })]);

    const outcome = await uploadSarifAnalysis(client, {
      owner: "GauravKarakoti",
      repo: "SecureFlow",
      commitSha: SHA,
      ref: pullRequestRef(42),
      document,
    });

    expect(outcome).toEqual({ status: "uploaded", id: "sarif-1", url: "https://api.github.com/x" });

    const [route, params] = client.request.mock.calls[0];
    expect(route).toBe("POST /repos/{owner}/{repo}/code-scanning/sarifs");
    expect(params.owner).toBe("GauravKarakoti");
    expect(params.repo).toBe("SecureFlow");
    expect(params.commit_sha).toBe(SHA);
    expect(params.ref).toBe("refs/pull/42/head");

    // The payload must survive the round trip with the fingerprint intact.
    const sent = decodeSarif(params.sarif as string);
    expect(sent.runs[0].results[0].partialFingerprints[FINGERPRINT_KEY]).toBe("wire-check");
  });

  it("sends checkout_uri only when one is supplied", async () => {
    const client = clientResolving();

    await uploadSarifAnalysis(client, {
      owner: "o",
      repo: "r",
      commitSha: SHA,
      ref: pullRequestRef(1),
      document: buildSarifDocument([]),
    });

    expect(client.request.mock.calls[0][1]).not.toHaveProperty("checkout_uri");
  });

  it("treats 403 as code scanning being unavailable, not as a failure", async () => {
    // A private repository without Advanced Security answers 403, and that must
    // never turn a green scan into a failed pull request check.
    const outcome = await uploadSarifAnalysis(clientRejecting(403), {
      owner: "o",
      repo: "r",
      commitSha: SHA,
      ref: pullRequestRef(1),
      document: buildSarifDocument([finding()]),
    });

    expect(outcome).toEqual({
      status: "skipped",
      reason: "code-scanning-unavailable",
      statusCode: 403,
    });
  });

  it("treats 404 the same way, which is what a missing permission looks like", async () => {
    const outcome = await uploadSarifAnalysis(clientRejecting(404), {
      owner: "o",
      repo: "r",
      commitSha: SHA,
      ref: pullRequestRef(1),
      document: buildSarifDocument([finding()]),
    });

    expect(outcome).toMatchObject({ status: "skipped", reason: "code-scanning-unavailable" });
  });

  it("reports an oversized payload distinctly", async () => {
    const outcome = await uploadSarifAnalysis(clientRejecting(413), {
      owner: "o",
      repo: "r",
      commitSha: SHA,
      ref: pullRequestRef(1),
      document: buildSarifDocument([finding()]),
    });

    expect(outcome).toMatchObject({ status: "skipped", reason: "payload-too-large" });
  });

  it("swallows any other failure so the scan still completes", async () => {
    const outcome = await uploadSarifAnalysis(clientRejecting(500), {
      owner: "o",
      repo: "r",
      commitSha: SHA,
      ref: pullRequestRef(1),
      document: buildSarifDocument([finding()]),
    });

    expect(outcome).toMatchObject({ status: "skipped", reason: "upload-failed", statusCode: 500 });
  });

  it("refuses to call GitHub with a commit SHA it would reject", async () => {
    const client = clientResolving();

    const outcome = await uploadSarifAnalysis(client, {
      owner: "o",
      repo: "r",
      commitSha: "not-a-sha",
      ref: pullRequestRef(1),
      document: buildSarifDocument([finding()]),
    });

    expect(outcome).toEqual({ status: "skipped", reason: "invalid-commit-sha" });
    expect(client.request).not.toHaveBeenCalled();
  });
});

describe("isValidCommitSha", () => {
  it("accepts SHA-1 and SHA-256 commit ids and rejects anything else", () => {
    expect(isValidCommitSha(SHA)).toBe(true);
    expect(isValidCommitSha("b".repeat(64))).toBe(true);
    expect(isValidCommitSha("a".repeat(39))).toBe(false);
    expect(isValidCommitSha("z".repeat(40))).toBe(false);
    expect(isValidCommitSha(undefined)).toBe(false);
  });
});

describe("pullRequestRef", () => {
  it("builds the ref format the endpoint documents", () => {
    expect(pullRequestRef(7)).toBe("refs/pull/7/head");
  });
});

describe("SARIF 2.1.0 schema, rule metadata, locations, and limits (#2924)", () => {
  it("validates empty, small, and very large (6,000+) result sets against the official SARIF 2.1.0 schema", () => {
    // 1. Empty result set
    const emptyDoc = buildSarifDocument([]);
    const emptyCheck = validateSarifAgainstOfficialSchema(emptyDoc);
    expect(emptyCheck.valid).toBe(true);
    expect(emptyCheck.errors).toEqual([]);
    expect(emptyCheck.metrics.resultCount).toBe(0);

    // 2. Small result set with explicit CWE + rule metadata + location normalization
    const smallDoc = buildSarifDocument([
      {
        type: "SECRET",
        severity: "CRITICAL",
        fileLocation: "./src\\secrets\\config.ts",
        lineStart: 12,
        lineEnd: 14,
        cwe: "cwe-798",
        description: "Hardcoded AWS secret access key",
        fingerprint: "fp-small-1",
      },
      {
        type: "VULNERABILITY",
        severity: "MEDIUM",
        fileLocation: "/src//api//users.ts",
        lineStart: 0,
        explanation: "Missing input validation",
        fingerprint: "fp-small-2",
      },
      {
        type: "MISCONFIG",
        severity: "LOW",
        fileLocation: "",
        description: "Insecure default option",
        fingerprint: "fp-small-3",
      },
    ]);
    const smallCheck = validateSarifAgainstOfficialSchema(smallDoc);
    expect(smallCheck.valid).toBe(true);
    expect(smallCheck.errors).toEqual([]);
    expect(
      smallDoc.runs[0].results.map((r) => r.locations[0].physicalLocation.artifactLocation.uri),
    ).toEqual(["src/secrets/config.ts", "src/api/users.ts", "unknown"]);
    // Unplaced/invalid line numbers must omit region rather than emitting line <= 0
    expect(smallDoc.runs[0].results[1].locations[0].physicalLocation.region).toBeUndefined();
    expect(smallDoc.runs[0].results[2].locations[0].physicalLocation.region).toBeUndefined();
    // Every rule descriptor has id, help text, helpUri, and CWE-* tag
    for (const rule of smallDoc.runs[0].tool.driver.rules) {
      expect(rule.id.length).toBeGreaterThan(0);
      expect(rule.help.text.length).toBeGreaterThan(0);
      expect(rule.helpUri).toMatch(/^https:\/\//);
      expect(rule.properties.tags.some((t) => /^CWE-\d+$/.test(t))).toBe(true);
    }

    // 3. Very large result set exceeding 5,000 results keeps highest severities with truncation note
    const hugeFindings: CodeScanningFinding[] = [
      ...Array.from({ length: 1_500 }, (_, i) => ({
        type: "LOW_TEST",
        severity: "LOW",
        fileLocation: `src/low/${i}.ts`,
        lineStart: i + 1,
        description: `Low finding ${i}`,
        fingerprint: `fp-low-${i}`,
      })),
      ...Array.from({ length: 4_500 }, (_, i) => ({
        type: i % 2 === 0 ? "SECRET" : "VULNERABILITY",
        severity: i < 100 ? "CRITICAL" : "HIGH",
        fileLocation: `src/high/${i}.ts`,
        lineStart: i + 1,
        description: `Critical/High finding ${i}`,
        fingerprint: `fp-high-${i}`,
      })),
    ];

    const largeDoc = buildSarifDocument(hugeFindings);
    const largeCheck = validateSarifAgainstOfficialSchema(largeDoc);
    expect(largeCheck.valid).toBe(true);
    expect(largeDoc.runs[0].results).toHaveLength(MAX_RESULTS);
    // All 4,500 CRITICAL/HIGH findings plus top 500 LOW findings retained (all errors before notes)
    expect(largeDoc.runs[0].results[0].level).toBe("error");
    expect(largeDoc.runs[0].results[4499].level).toBe("error");
    expect(largeDoc.runs[0].results[4500].level).toBe("note");
    expect(
      largeDoc.runs[0].invocations?.[0]?.toolExecutionNotifications?.[0]?.message.text,
    ).toMatch(/truncated 1000 lower-severity finding\(s\)/);
    expect(largeDoc.runs[0].properties).toMatchObject({
      truncated: true,
      totalFindingsCount: 6_000,
      keptFindingsCount: MAX_RESULTS,
      omittedFindingsCount: 1_000,
    });
  });

  it("truncates to fit JSON and gzip byte limits while retaining highest-severity results and valid ruleIndex", () => {
    expect(MAX_SARIF_JSON_BYTES).toBe(50 * 1024 * 1024);
    expect(MAX_SARIF_GZIP_BYTES).toBe(10 * 1024 * 1024);

    const mixed: CodeScanningFinding[] = [
      {
        type: "MISCONFIG",
        severity: "LOW",
        fileLocation: "src/low.ts",
        lineStart: 1,
        description: "Low finding " + "A".repeat(400),
        fingerprint: "fp-low",
      },
      {
        type: "SECRET",
        severity: "CRITICAL",
        fileLocation: "src/critical.ts",
        lineStart: 10,
        description: "Critical credential leak",
        fingerprint: "fp-critical",
      },
      {
        type: "VULNERABILITY",
        severity: "MEDIUM",
        fileLocation: "src/medium.ts",
        lineStart: 20,
        description: "Medium finding " + "B".repeat(400),
        fingerprint: "fp-medium",
      },
    ];

    const tightDoc = buildSarifDocument(mixed, {
      maxJsonBytes: 2_600,
      maxGzipBytes: 1_600,
    });
    const validation = validateSarifAgainstOfficialSchema(tightDoc, {
      maxJsonBytes: 2_600,
      maxGzipBytes: 1_600,
    });
    expect(validation.valid).toBe(true);
    expect(tightDoc.runs[0].results.length).toBeGreaterThan(0);
    expect(tightDoc.runs[0].results.length).toBeLessThan(mixed.length);
    // Critical finding must be first
    expect(tightDoc.runs[0].results[0].partialFingerprints?.[FINGERPRINT_KEY]).toBe("fp-critical");
    expect(tightDoc.runs[0].properties?.truncated).toBe(true);
    // Every remaining result ruleIndex must match rule in driver.rules
    for (const res of tightDoc.runs[0].results) {
      expect(tightDoc.runs[0].tool.driver.rules[res.ruleIndex]?.id).toBe(res.ruleId);
    }
  });

  it("rejects documents missing CWE tags, help text, valid URIs, or exceeding result caps in validateSarifAgainstOfficialSchema", () => {
    const malformed = {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "SecureFlow",
              rules: [
                {
                  id: "RULE-NO-META",
                  properties: { tags: ["security"] },
                },
              ],
            },
          },
          results: [
            {
              ruleId: "RULE-NO-META",
              ruleIndex: 99,
              message: { text: "Missing metadata and invalid location" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "/abs\\bad.ts" },
                    region: { startLine: 0 },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const res = validateSarifAgainstOfficialSchema(malformed);
    expect(res.valid).toBe(false);
    expect(res.errors.some((e) => e.includes("help.text and helpUri"))).toBe(true);
    expect(res.errors.some((e) => e.includes("CWE-*"))).toBe(true);
    expect(res.errors.some((e) => e.includes("out of bounds"))).toBe(true);
    expect(res.errors.some((e) => e.includes("relative POSIX path"))).toBe(true);
    expect(validateSarifDocumentSchema(malformed).valid).toBe(false);
  });
});
