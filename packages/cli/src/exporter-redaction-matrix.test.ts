import { describe, it, expect } from "vitest";
import { getExporter } from "./exporters.js";
import { generateSarifReport } from "./sarif.js";
import {
  KNOWN_SECRET_RULES,
  REDACTION_PLACEHOLDER,
  maskKnownSecretFormats,
  maskSecrets,
} from "./secret-masker.js";
import { formatScanResults, type FileScanResult } from "./scanner.js";

/**
 * One realistic source line per entry in KNOWN_SECRET_RULES (#2453).
 *
 * `secret` is the part of the line that must never reach a report. Values are
 * built from pieces so the repository does not contain real-looking
 * credentials that trip secret scanners. Every value is a made-up example.
 */
interface SecretSample {
  line: string;
  secret: string;
}

const j = (...parts: string[]) => parts.join("");

const SECRET_SAMPLES: Record<string, SecretSample> = {
  "aws-access-key-id": {
    secret: j("AKIA", "IOSFODNN7EXAMPLE"),
    line: `console.log("key", "${j("AKIA", "IOSFODNN7EXAMPLE")}")`,
  },
  "aws-secret-access-key": {
    secret: j("wJalrXUtnFEMI/K7MDENG", "/bPxRfiCYEXAMPLEKEY"),
    line: `console.log("aws_secret_access_key = '${j("wJalrXUtnFEMI/K7MDENG", "/bPxRfiCYEXAMPLEKEY")}'")`,
  },
  "github-token": {
    secret: j("ghp_", "1234567890abcdefghijklmnopqrstuvwxyzAB"),
    line: `console.log("gh", "${j("ghp_", "1234567890abcdefghijklmnopqrstuvwxyzAB")}")`,
  },
  "github-fine-grained": {
    secret: j(
      "github_pat_",
      "11ABCDEFG0abcdefghij_",
      "klmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghi",
    ),
    line: `console.log("pat", "${j("github_pat_", "11ABCDEFG0abcdefghij_", "klmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghi")}")`,
  },
  "google-api-key": {
    secret: j("AIza", "SyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW"),
    line: `console.log("maps", "${j("AIza", "SyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW")}")`,
  },
  stripe: {
    secret: j("sk_", "live_", "4eC39HqLyjWDarjtT1zdp7dc"),
    line: `console.log("stripe", "${j("sk_", "live_", "4eC39HqLyjWDarjtT1zdp7dc")}")`,
  },
  "slack-token": {
    secret: j("xox", "b-123456789012-abcdefghijklmnop"),
    line: `console.log("slack", "${j("xox", "b-123456789012-abcdefghijklmnop")}")`,
  },
  "slack-webhook": {
    secret: j("https://hooks.slack.com/services/", "T00000000/B00000000/abcdefghijklmnopqrstuvwx"),
    line: `console.log("hook", "${j("https://hooks.slack.com/services/", "T00000000/B00000000/abcdefghijklmnopqrstuvwx")}")`,
  },
  sendgrid: {
    secret: j("SG", ".abcdefghijklmnop", ".qrstuvwxyz012345"),
    line: `console.log("mail", "${j("SG", ".abcdefghijklmnop", ".qrstuvwxyz012345")}")`,
  },
  "npm-token": {
    secret: j("npm_", "abcdefghijklmnopqrstuvwxyz0123456789"),
    line: `console.log("npm", "${j("npm_", "abcdefghijklmnopqrstuvwxyz0123456789")}")`,
  },
  twilio: {
    secret: j("AC", "0123456789abcdef0123456789abcdef"),
    line: `console.log("twilio", "${j("AC", "0123456789abcdef0123456789abcdef")}")`,
  },
  "gitlab-token": {
    secret: j("glpat", "-abcdefghij0123456789"),
    line: `console.log("gitlab", "${j("glpat", "-abcdefghij0123456789")}")`,
  },
  "gitlab-deploy-token": {
    secret: j("gldt", "-abcdefghij0123456789"),
    line: `console.log("deploy", "${j("gldt", "-abcdefghij0123456789")}")`,
  },
  "hashicorp-vault-token": {
    secret: j("hvs", ".abcdefghijklmnopqrstuvwx"),
    line: `console.log("vault", "${j("hvs", ".abcdefghijklmnopqrstuvwx")}")`,
  },
  "huggingface-token": {
    secret: j("hf", "_abcdefghijklmnopqrstuvwxyzABCDEFGH"),
    line: `console.log("hf", "${j("hf", "_abcdefghijklmnopqrstuvwxyzABCDEFGH")}")`,
  },
  jwt: {
    secret: j(
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
      ".eyJzdWIiOiIxMjM0NTY3ODkwIn0",
      ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    ),
    line: `console.log("jwt", "${j("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", ".eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")}")`,
  },
  "private-key-header": {
    secret: "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
    line: `console.log("${j("-----BEGIN ", "PRIVATE KEY-----")}MIIEvQIBADANBgkqhkiG9w0BAQEFAASC${j("-----END ", "PRIVATE KEY-----")}")`,
  },
  "url-embedded-credentials": {
    secret: "Sup3rS3cretPw",
    line: `console.log("postgres://admin:Sup3rS3cretPw@db.internal:5432/app")`,
  },
  "qnx-software-center-credential": {
    secret: "Qnx-P4ssw0rd-Example",
    line: `console.log("qnxsoftwarecenter -myqnx.password Qnx-P4ssw0rd-Example")`,
  },
  "sshpass-password": {
    secret: "Hunter2-Example-Pass",
    line: `console.log("sshpass -p Hunter2-Example-Pass ssh root@10.0.0.5")`,
  },
  "auth-header-bearer": {
    secret: "abcdEFGH1234ijklMNOP5678qrstUVWX",
    line: `console.log("Authorization: Bearer abcdEFGH1234ijklMNOP5678qrstUVWX")`,
  },
  "auth-header-basic": {
    secret: "dXNlcjpwYXNzd29yZDEyMzQ1Ng==",
    line: `console.log("Authorization: Basic dXNlcjpwYXNzd29yZDEyMzQ1Ng==")`,
  },
  "quoted-secret-assignment": {
    secret: "n0t-a-real-value-9f3k",
    line: `console.log({ client_secret: "n0t-a-real-value-9f3k" })`,
  },
  "bare-secret-assignment": {
    secret: "Xk29fj3Lm0q",
    line: `console.log("DB_PASSWORD=Xk29fj3Lm0q")`,
  },
};

const SAMPLE_IDS = KNOWN_SECRET_RULES.map((rule) => rule.id);

const FORMATS = ["json", "csv", "markdown", "html", "junit", "sarif"] as const;

const scanOf = (sample: SecretSample, extra: Record<string, unknown> = {}): FileScanResult[] => [
  {
    path: "src/app.ts",
    violations: [
      {
        line: 7,
        text: sample.line,
        reason: "Sensitive value logged",
        severity: "CRITICAL",
        ...extra,
      },
    ],
  },
];

describe("secret redaction matrix: every rule through every exporter (#2453)", () => {
  it("has a sample line for every KNOWN_SECRET_RULES entry and no stale samples", () => {
    expect(Object.keys(SECRET_SAMPLES).sort()).toEqual([...SAMPLE_IDS].sort());
  });

  describe.each(SAMPLE_IDS)("rule %s", (id) => {
    const sample = SECRET_SAMPLES[id]!;

    it("is masked by its own pattern, without help from the entropy check", () => {
      const masked = maskKnownSecretFormats(sample.line);
      expect(masked).not.toContain(sample.secret);
      expect(masked).toContain(REDACTION_PLACEHOLDER);
    });

    it.each(FORMATS)("never reaches the %s export", (format) => {
      const output = getExporter(format).export(scanOf(sample), { failOnThreshold: "NONE" });
      expect(output).not.toContain(sample.secret);
      expect(output).toContain(REDACTION_PLACEHOLDER);
    });

    it.each(FORMATS)("never reaches the %s export when the rule is a custom rule", (format) => {
      const output = getExporter(format).export(
        scanOf(sample, { custom: true, ruleId: "team-rule" }),
        { failOnThreshold: "NONE" },
      );
      expect(output).not.toContain(sample.secret);
      expect(output).toContain(REDACTION_PLACEHOLDER);
    });

    it("is masked in the SARIF output for suppressed findings too", () => {
      const results: FileScanResult[] = [
        {
          path: "src/app.ts",
          violations: [],
          suppressedViolations: [
            {
              line: 3,
              text: sample.line,
              reason: "Sensitive value logged",
              severity: "HIGH",
              suppression: { reason: "accepted risk" },
            },
          ],
        },
      ];
      const serialized = JSON.stringify(generateSarifReport(results));
      expect(serialized).not.toContain(sample.secret);
    });

    it("is masked in AI findings for the JSON and SARIF exporters", () => {
      const aiFindings = [
        {
          type: "SECRET_EXPOSURE",
          severity: "HIGH",
          description: `Credential found: ${sample.line}`,
          fileLocation: "src/ai.ts",
          lineStart: 4,
          codeSnippet: sample.line,
          isZeroDay: false,
        },
      ];
      for (const format of ["json", "sarif"] as const) {
        const output = getExporter(format).export([], { aiFindings });
        expect(output).not.toContain(sample.secret);
        expect(output).toContain(REDACTION_PLACEHOLDER);
      }
    });
  });

  it("keeps ordinary text readable around a redacted secret", () => {
    const sample = SECRET_SAMPLES["github-token"]!;
    expect(maskSecrets(sample.line)).toBe(`console.log("gh", "${REDACTION_PLACEHOLDER}")`);
  });
});

describe("rule variants that used to slip through (#2453)", () => {
  const pemOpen = (kind: string) =>
    j("-----BEGIN ", kind, "PRIVATE KEY", kind === "PGP " ? " BLOCK" : "", "-----");
  const pemClose = (kind: string) =>
    j("-----END ", kind, "PRIVATE KEY", kind === "PGP " ? " BLOCK" : "", "-----");
  const body = "MIIFHDBOBgkqhkiG9w0BAQ0wQTApBgkq";

  it.each(["", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED ", "PGP "])(
    "masks a complete %sprivate key block",
    (kind) => {
      const masked = maskKnownSecretFormats(`${pemOpen(kind)}\n${body}\n${pemClose(kind)}`);
      expect(masked).toBe(REDACTION_PLACEHOLDER);
    },
  );

  it("masks a private key whose END line was cut off", () => {
    const masked = maskKnownSecretFormats(`key:\n${pemOpen("RSA ")}\n${body}\nabc123`);
    expect(masked).toBe(`key:\n${REDACTION_PLACEHOLDER}`);
  });

  it("masks Stripe webhook signing secrets", () => {
    const secret = j("whsec", "_abcdefghijklmnopqrstuvwxyz012345");
    expect(maskKnownSecretFormats(`const s = "${secret}"`)).toBe(
      `const s = "${REDACTION_PLACEHOLDER}"`,
    );
  });

  it("masks Slack app-level tokens", () => {
    const secret = j("xapp", "-1-A0123456789-1234567890123-abcdef0123456789abcdef0123456789");
    expect(maskKnownSecretFormats(`token=${secret}`)).not.toContain("A0123456789");
  });

  describe("passwords inside URLs", () => {
    it.each([
      [
        "postgres://admin:Sup3rS3cretPw@db.internal:5432/app",
        `postgres://admin:${REDACTION_PLACEHOLDER}@db.internal:5432/app`,
      ],
      ["redis://:Sup3rS3cretPw@cache:6379", `redis://:${REDACTION_PLACEHOLDER}@cache:6379`],
      [
        "mongodb+srv://u:Sup3rS3cretPw@cluster0.example.net/db",
        `mongodb+srv://u:${REDACTION_PLACEHOLDER}@cluster0.example.net/db`,
      ],
    ])("masks the password in %s", (input, expected) => {
      expect(maskKnownSecretFormats(input)).toBe(expected);
    });

    it.each([
      "postgres://admin:${DB_PASSWORD}@db.internal/app",
      "postgres://admin:<password>@db.internal/app",
      "https://example.com:8080/path",
      "https://user@example.com/path",
      "mailto:someone@example.com",
    ])("leaves %s alone", (input) => {
      expect(maskKnownSecretFormats(input)).toBe(input);
    });
  });
});

describe("report fields other than the source line (#2453)", () => {
  const token = j("ghp_", "1234567890abcdefghijklmnopqrstuvwxyzAB");

  it("masks the source line and the inline suppression justification in `--format json`", () => {
    const results: FileScanResult[] = [
      {
        path: "src/app.ts",
        violations: [
          { line: 1, text: `console.log("${token}")`, reason: "Sensitive value logged" },
        ],
        suppressedViolations: [
          {
            line: 2,
            text: `console.log("${token}")`,
            reason: "Sensitive value logged",
            suppression: { reason: `rotated, was ${token}` },
          },
        ],
      },
    ];

    const output = formatScanResults(results, "json");

    expect(output).not.toContain(token);
    const parsed = JSON.parse(output);
    expect(Array.isArray(parsed)).toBe(true);
    expect(parsed[0].violations[0].text).toBe(`console.log("${REDACTION_PLACEHOLDER}")`);
    expect(parsed[0].suppressedViolations[0].suppression.reason).toBe(
      `rotated, was ${REDACTION_PLACEHOLDER}`,
    );
  });

  it("does not change the input results while redacting the JSON output", () => {
    const results: FileScanResult[] = [
      { path: "a.ts", violations: [{ line: 1, text: `x = "${token}"`, reason: "r" }] },
    ];
    formatScanResults(results, "json");
    expect(results[0]!.violations[0]!.text).toContain(token);
  });

  it("masks the SARIF suppression justification", () => {
    const results: FileScanResult[] = [
      {
        path: "src/app.ts",
        violations: [],
        suppressedViolations: [
          {
            line: 3,
            text: "console.log(x)",
            reason: "Sensitive value logged",
            suppression: { reason: `accepted, token ${token}` },
          },
        ],
      },
    ];
    const serialized = JSON.stringify(generateSarifReport(results));
    expect(serialized).not.toContain(token);
    expect(serialized).toContain(`accepted, token ${REDACTION_PLACEHOLDER}`);
  });

  it("masks credentials in SARIF remediation text but leaves a safe patch alone", () => {
    const results: FileScanResult[] = [
      {
        path: "src/app.ts",
        violations: [{ line: 5, text: "console.log(x)", reason: "r", severity: "HIGH" }],
      },
    ];
    const sarif = (patch: string) =>
      generateSarifReport(results, { remediations: { "src/app.ts:5": patch } });

    const leaky = sarif(`const t = "${token}";`).runs[0]!.results[0]!.fixes![0]!;
    expect(JSON.stringify(leaky)).not.toContain(token);

    const safe = sarif("const t = process.env.GITHUB_TOKEN;").runs[0]!.results[0]!.fixes![0]!;
    expect(safe.artifactChanges?.[0]?.replacements?.[0]?.insertedContent?.text).toBe(
      "const t = process.env.GITHUB_TOKEN;",
    );
  });
});
