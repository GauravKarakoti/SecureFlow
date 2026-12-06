import { describe, it, expect } from "vitest";
import {
  createLogger,
  REDACTED_PLACEHOLDER,
  TRUNCATED_MARKER,
  type EmittableLevel,
} from "@/lib/logger";
import { ESLint } from "eslint";

function captureLogger(level: EmittableLevel = "debug") {
  const lines: Array<{ level: EmittableLevel; line: string }> = [];
  const log = createLogger({
    level,
    pretty: false,
    sink: (lvl, line) => lines.push({ level: lvl, line }),
    now: () => new Date("2026-11-29T12:00:00.000Z"),
  });
  return { log, lines, records: () => lines.map((l) => JSON.parse(l.line)) };
}

describe("Central Logger Redaction & Error-Path Secret Leak Prevention (#2102)", () => {
  describe("Known token formats in error paths", () => {
    const knownTokens: Array<[string, string]> = [
      ["ghp_" + "111122223333444455556666777788889999", "GitHub personal access token (classic)"],
      ["gho_" + "111122223333444455556666777788889999", "GitHub OAuth access token"],
      ["ghu_" + "111122223333444455556666777788889999", "GitHub user-to-server token"],
      [
        "ghs_" + "111122223333444455556666777788889999",
        "GitHub server-to-server installation token",
      ],
      ["ghr_" + "111122223333444455556666777788889999", "GitHub refresh token"],
      ["github_pat_" + "11ABCDEFG0abcdefghijklmnop_1234567890", "GitHub fine-grained PAT"],
      ["glpat-" + "1234567890abcdef1234", "GitLab personal access token"],
      ["sk-" + "1234567890abcdefghijklmnopqrstuv", "OpenAI API key"],
      ["sk-proj-" + "1234567890abcdefghijklmnopqrstuvwxyz", "OpenAI project API key"],
      ["sk-ant-api03-" + "1234567890abcdefghijklmnopqrstuvwxyz", "Anthropic API key"],
      ["xoxb-" + "000000000000-0000000000000-dummybottokenvalue00", "Slack bot token"],
      ["xoxp-" + "000000000000-0000000000000-dummyusertokenvalue0", "Slack user token"],
      ["AKIA" + "1234567890ABCDEF", "AWS access key id"],
      ["npm_" + "1234567890abcdefghijklmnopqrstuv", "npm access token"],
      ["hf_" + "1234567890abcdefghijklmnopqrstuvwxyz", "HuggingFace user token"],
    ];

    it.each(knownTokens)(
      "asserts %s (%s) never appears in captured logs when thrown in error path",
      (token) => {
        const { log, lines, records } = captureLogger();

        try {
          throw new Error(`Upstream API failed with token: ${token} at endpoint`);
        } catch (err: unknown) {
          log.error("Failed downstream request", {
            error: err,
            failedToken: token,
            detail: `bearer ${token}`,
          });
        }

        expect(lines).toHaveLength(1);
        const line = lines[0].line;
        expect(line).not.toContain(token);
        const record = records()[0];
        expect(JSON.stringify(record)).not.toContain(token);
        expect(record.failedToken).toBe(REDACTED_PLACEHOLDER);
      },
    );

    it("asserts Bearer and Basic authentication headers in errors are redacted", () => {
      const { log, lines } = captureLogger();
      const bearer = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload.sig1234567890";

      try {
        throw new Error(`HTTP 401 Unauthorized: Authorization: ${bearer}`);
      } catch (err: unknown) {
        log.error("Authentication handshake failed", {
          headers: { authorization: bearer },
          cause: err,
        });
      }

      const output = lines[0].line;
      expect(output).not.toContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");
      expect(output).toContain("Bearer [REDACTED_TOKEN]");
    });

    it("asserts PEM private key blocks never appear in error logs", () => {
      const { log, lines } = captureLogger();
      const pem = [
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEowIBAAKCAQEA0Y3y8fQ3Kq2+TEST+DUMMY+KEY+DATA+NOT+REAL",
        "ABCDEF1234567890abcdef1234567890==",
        "-----END RSA PRIVATE KEY-----",
      ].join("\n");

      try {
        throw new Error(`Failed to load GitHub App credentials:\n${pem}`);
      } catch (err: unknown) {
        log.error("App initialization failed", { key: pem, error: err });
      }

      const output = lines[0].line;
      expect(output).not.toContain("MIIEowIBAAKCAQEA0Y3y8fQ3Kq2+TEST+DUMMY+KEY+DATA+NOT+REAL");
      expect(output).toContain("[REDACTED_PRIVATE_KEY]");
    });

    it("asserts configured environment secrets never appear in error logs", () => {
      const original = process.env.GITHUB_WEBHOOK_SECRET;
      try {
        process.env.GITHUB_WEBHOOK_SECRET = "whsec_super_confidential_webhook_secret_value_99";
        const { log, lines } = captureLogger();

        try {
          throw new Error(
            "Signature mismatch: computed sha256 with key whsec_super_confidential_webhook_secret_value_99",
          );
        } catch (err: unknown) {
          log.error("Webhook verification error", {
            err,
            webhookSecret: "whsec_super_confidential_webhook_secret_value_99",
          });
        }

        const output = lines[0].line;
        expect(output).not.toContain("whsec_super_confidential_webhook_secret_value_99");
        expect(output).toContain("[REDACTED_SECRET]");
      } finally {
        process.env.GITHUB_WEBHOOK_SECRET = original;
      }
    });
  });

  describe("Payload truncation with marker", () => {
    it("asserts large payloads and oversized strings are truncated with [TRUNCATED] marker", () => {
      const { log, records } = captureLogger();
      const bulkyData = "B".repeat(5000);

      log.warn("Bulky payload received", {
        data: bulkyData,
        message: "Oversized error log ".repeat(300),
      });

      const record = records()[0];
      expect(record.data).toContain(TRUNCATED_MARKER);
      expect((record.data as string).length).toBeLessThan(2100);
      expect(record.message).toContain(TRUNCATED_MARKER);
    });
  });

  describe("Lint enforcement against direct console or logger bypass", () => {
    it("rejects direct console usage with ESLint no-console rule", async () => {
      const eslint = new ESLint({
        overrideConfigFile: true,
        overrideConfig: [
          {
            files: ["**/*.ts"],
            rules: {
              "no-console": "error",
            },
          },
        ],
      });

      const [result] = await eslint.lintText("console.log('leaked credential');", {
        filePath: "src/api/test.ts",
      });

      expect(result.errorCount).toBeGreaterThan(0);
      expect(result.messages.some((m) => m.ruleId === "no-console")).toBe(true);
    });

    it("rejects direct console.* methods (info, warn, error, debug)", async () => {
      const eslint = new ESLint({
        overrideConfigFile: true,
        overrideConfig: [
          {
            files: ["**/*.ts"],
            rules: {
              "no-console": "error",
            },
          },
        ],
      });

      const code = `
        console.info('info');
        console.warn('warn');
        console.error('error');
        console.debug('debug');
      `;

      const [result] = await eslint.lintText(code, {
        filePath: "src/api/test-all-console.ts",
      });

      expect(result.errorCount).toBe(4);
    });
  });
});
