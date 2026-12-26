import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { describe, expect, it } from "vitest";
import { ENV_SCHEMA_KEYS, formatEnvErrors, isSecretEnvVar, validateEnv } from "./env";
import { ENV_VAR_DOCS, checkEnvExampleMatchesSchema, generateEnvDocsMarkdown } from "./env-docs";

const validPrivateKey = `-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Y3y
-----END RSA PRIVATE KEY-----`;

const validEnv = {
  DATABASE_URL: "postgres://localhost/test",
  DATABASE_POOL_URL: "postgres://localhost/test",
  GROQ_API_KEY: "test-groq-super-secret-key-12345",
  GITHUB_APP_ID: "123",
  GITHUB_WEBHOOK_SECRET: "webhook-secret-98765",
  GITHUB_PRIVATE_KEY: validPrivateKey,
  GITHUB_CLIENT_ID: "client-id",
  GITHUB_CLIENT_SECRET: "client-secret-abcde",
  AUTH_SECRET: "auth-secret-top-secret-54321",
  AUTH_URL: "http://localhost:3000",
  NEXT_PUBLIC_APP_URL: "http://localhost:3000",
};

describe("environment validation (src/lib/env.ts)", () => {
  it("accepts valid environment variables", () => {
    expect(validateEnv(validEnv)).toMatchObject(validEnv);
  });

  it("accepts valid private key with literal \\n sequences", () => {
    const envWithEscapedNewlines = {
      ...validEnv,
      GITHUB_PRIVATE_KEY:
        "-----BEGIN PRIVATE KEY-----\\nMIIEowIBAAKCAQEA\\n-----END PRIVATE KEY-----",
    };
    expect(validateEnv(envWithEscapedNewlines)).toBeDefined();
  });

  it("fails fast on missing required variables with a clear message naming them", () => {
    const { GROQ_API_KEY, DATABASE_URL, ...incompleteEnv } = validEnv;

    expect(() => validateEnv(incompleteEnv)).toThrow(/DATABASE_URL/);
    expect(() => validateEnv(incompleteEnv)).toThrow(/GROQ_API_KEY/);
  });

  it("rejects invalid or malformed private keys (e.g. missing header/footer)", () => {
    const invalidKeyEnv = {
      ...validEnv,
      GITHUB_PRIVATE_KEY: "broken-private-key-without-header-or-footer",
    };

    expect(() => validateEnv(invalidKeyEnv)).toThrow(/Invalid private key format/);
  });

  it("rejects negative or non-numeric TRUSTED_PROXY_HOP_COUNT", () => {
    const negativeHopEnv = {
      ...validEnv,
      TRUSTED_PROXY_HOP_COUNT: "-1",
    };
    expect(() => validateEnv(negativeHopEnv)).toThrow(
      /TRUSTED_PROXY_HOP_COUNT must be a non-negative integer/,
    );

    const nonNumericHopEnv = {
      ...validEnv,
      TRUSTED_PROXY_HOP_COUNT: "invalid_hops",
    };
    expect(() => validateEnv(nonNumericHopEnv)).toThrow(
      /TRUSTED_PROXY_HOP_COUNT must be a non-negative integer/,
    );

    const floatHopEnv = {
      ...validEnv,
      TRUSTED_PROXY_HOP_COUNT: "1.5",
    };
    expect(() => validateEnv(floatHopEnv)).toThrow(
      /TRUSTED_PROXY_HOP_COUNT must be a non-negative integer/,
    );
  });

  it("accepts valid TRUSTED_PROXY_HOP_COUNT", () => {
    const validHopEnv = {
      ...validEnv,
      TRUSTED_PROXY_HOP_COUNT: "2",
    };
    expect(validateEnv(validHopEnv).TRUSTED_PROXY_HOP_COUNT).toBe("2");
  });

  it("rejects malformed URLs for AUTH_URL and NEXT_PUBLIC_APP_URL", () => {
    const badUrlEnv = {
      ...validEnv,
      AUTH_URL: "not-a-valid-url",
    };
    expect(() => validateEnv(badUrlEnv)).toThrow(/AUTH_URL must be a valid URL/);
  });

  it("never prints secret values in error messages", () => {
    const badSecretEnv = {
      ...validEnv,
      GROQ_API_KEY: "", // invalid empty string
      GITHUB_PRIVATE_KEY: "malformed-secret-private-key-data-123456789",
      AUTH_SECRET: "",
    };

    try {
      validateEnv(badSecretEnv);
      expect.fail("Should have thrown an error");
    } catch (err: any) {
      expect(err.message).not.toContain("malformed-secret-private-key-data-123456789");
      expect(err.message).toContain("GITHUB_PRIVATE_KEY");
      expect(err.message).toContain("[value redacted]");
    }
  });

  it("redacts SMTP_PASS and BREVO_API_KEY if validation errors occur", () => {
    const issues = [
      {
        code: "custom" as const,
        path: ["SMTP_PASS"],
        message: "Invalid secret",
      },
      {
        code: "custom" as const,
        path: ["BREVO_API_KEY"],
        message: "Invalid secret",
      },
    ];
    const formatted = formatEnvErrors(issues as any, {
      SMTP_PASS: "super-secret-smtp-password",
      BREVO_API_KEY: "xkeysib-super-secret-brevo-api-key",
    });
    expect(formatted).not.toContain("super-secret-smtp-password");
    expect(formatted).not.toContain("xkeysib-super-secret-brevo-api-key");
    expect(formatted).toContain("[value redacted]");
  });

  it("allows optional variables to be omitted", () => {
    expect(validateEnv(validEnv)).toBeDefined();
  });

  it("validates AI_PROVIDER and accepts supported providers", () => {
    for (const provider of ["groq", "ollama", "vllm", "openai", "custom"]) {
      const validAiEnv = {
        ...validEnv,
        AI_PROVIDER: provider,
      };
      expect(validateEnv(validAiEnv).AI_PROVIDER).toBe(provider);
    }
  });

  it("rejects invalid AI_PROVIDER with clear error", () => {
    const invalidAiEnv = {
      ...validEnv,
      AI_PROVIDER: "invalid_provider",
    };
    expect(() => validateEnv(invalidAiEnv)).toThrow(
      /AI_PROVIDER must be one of: groq, ollama, vllm, openai, custom/,
    );
  });

  it("validates AI_BASE_URL and rejects malformed URLs", () => {
    const badBaseUrlEnv = {
      ...validEnv,
      AI_BASE_URL: "not-a-valid-http-url",
    };
    expect(() => validateEnv(badBaseUrlEnv)).toThrow(
      /AI_BASE_URL must be a valid HTTP or HTTPS URL/,
    );

    const validBaseUrlEnv = {
      ...validEnv,
      AI_BASE_URL: "http://localhost:11434/v1",
    };
    expect(validateEnv(validBaseUrlEnv).AI_BASE_URL).toBe("http://localhost:11434/v1");
  });

  it("validates AI_MODEL and rejects empty string", () => {
    const emptyModelEnv = {
      ...validEnv,
      AI_MODEL: "",
    };
    expect(() => validateEnv(emptyModelEnv)).toThrow(/AI_MODEL cannot be empty if specified/);

    const validModelEnv = {
      ...validEnv,
      AI_MODEL: "llama3.3",
    };
    expect(validateEnv(validModelEnv).AI_MODEL).toBe("llama3.3");
  });

  it("allows omitting GROQ_API_KEY when AI_SELF_HOSTED_ONLY=true with a self-hosted provider and rejects groq/openai (#3207)", () => {
    const { GROQ_API_KEY: _omitted, ...envWithoutGroq } = validEnv;

    const selfHostedOk = validateEnv({
      ...envWithoutGroq,
      AI_PROVIDER: "ollama",
      AI_BASE_URL: "http://127.0.0.1:11434/v1",
      AI_SELF_HOSTED_ONLY: "true",
    });
    expect(selfHostedOk.AI_PROVIDER).toBe("ollama");
    expect(selfHostedOk.AI_SELF_HOSTED_ONLY).toBe("true");

    expect(() =>
      validateEnv({
        ...envWithoutGroq,
        AI_PROVIDER: "groq",
        AI_SELF_HOSTED_ONLY: "true",
      }),
    ).toThrow(/disallowed when AI_SELF_HOSTED_ONLY=true/);

    expect(() =>
      validateEnv({
        ...envWithoutGroq,
        AI_PROVIDER: "custom",
        AI_SELF_HOSTED_ONLY: "true",
      }),
    ).toThrow(/AI_BASE_URL is required for AI_PROVIDER=custom/);
  });

  describe("GitHub Enterprise Server environment validation", () => {
    it("defaults GITHUB_API_URL to https://api.github.com when not supplied", () => {
      const parsed = validateEnv(validEnv);
      expect(parsed.GITHUB_API_URL).toBe("https://api.github.com");
      expect(parsed.GITHUB_WEB_URL).toBeUndefined();
    });

    it("accepts custom GITHUB_API_URL and GITHUB_WEB_URL", () => {
      const parsed = validateEnv({
        ...validEnv,
        GITHUB_API_URL: "https://ghe.mycorp.com/api/v3",
        GITHUB_WEB_URL: "https://ghe.mycorp.com",
      });
      expect(parsed.GITHUB_API_URL).toBe("https://ghe.mycorp.com/api/v3");
      expect(parsed.GITHUB_WEB_URL).toBe("https://ghe.mycorp.com");
    });

    it("rejects non-HTTPS GITHUB_API_URL in production mode", () => {
      expect(() =>
        validateEnv({
          ...validEnv,
          NODE_ENV: "production",
          GITHUB_API_URL: "http://ghe.mycorp.com/api/v3",
        }),
      ).toThrow(/GITHUB_API_URL must use HTTPS in production/);
    });

    it("rejects non-HTTPS GITHUB_WEB_URL in production mode", () => {
      expect(() =>
        validateEnv({
          ...validEnv,
          NODE_ENV: "production",
          GITHUB_WEB_URL: "http://ghe.mycorp.com",
        }),
      ).toThrow(/GITHUB_WEB_URL must use HTTPS in production/);
    });

    it("allows non-HTTPS GITHUB_API_URL in development mode", () => {
      const parsed = validateEnv({
        ...validEnv,
        NODE_ENV: "development",
        GITHUB_API_URL: "http://localhost:8080/api/v3",
      });
      expect(parsed.GITHUB_API_URL).toBe("http://localhost:8080/api/v3");
    });

    it("rejects malformed GITHUB_API_URL", () => {
      expect(() =>
        validateEnv({
          ...validEnv,
          GITHUB_API_URL: "not-a-valid-url",
        }),
      ).toThrow(/GITHUB_API_URL must be a valid URL/);
    });
  });

  describe("file-based secrets validation (<NAME>_FILE) (#1893)", () => {
    it("successfully validates and populates secrets supplied via <NAME>_FILE", () => {
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-env-test-"));
      try {
        const groqFile = path.join(tempDir, "groq_key.txt");
        const keyFile = path.join(tempDir, "key.pem");
        const authFile = path.join(tempDir, "auth.txt");

        fs.writeFileSync(groqFile, "gsk_file_supplied_groq_api_key_12345\n", "utf8");
        fs.writeFileSync(keyFile, `${validPrivateKey}\n`, "utf8");
        fs.writeFileSync(authFile, "file_supplied_auth_secret_99999\r\n", "utf8");

        const { GROQ_API_KEY, GITHUB_PRIVATE_KEY, AUTH_SECRET, ...baseEnv } = validEnv;

        const envWithFiles = {
          ...baseEnv,
          GROQ_API_KEY_FILE: groqFile,
          GITHUB_PRIVATE_KEY_FILE: keyFile,
          AUTH_SECRET_FILE: authFile,
        };

        const result = validateEnv(envWithFiles);
        expect(result.GROQ_API_KEY).toBe("gsk_file_supplied_groq_api_key_12345");
        expect(result.GITHUB_PRIVATE_KEY).toBe(validPrivateKey);
        expect(result.AUTH_SECRET).toBe("file_supplied_auth_secret_99999");
      } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("rejects startup when both direct variable and _FILE are specified", () => {
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-env-test-"));
      try {
        const dbFile = path.join(tempDir, "db.txt");
        fs.writeFileSync(dbFile, "postgres://localhost/file-db\n", "utf8");

        const envWithBoth = {
          ...validEnv,
          DATABASE_URL_FILE: dbFile,
        };

        expect(() => validateEnv(envWithBoth)).toThrow(
          /Cannot specify both DATABASE_URL and DATABASE_URL_FILE/,
        );
      } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("rejects startup when a _FILE points to a non-existent file", () => {
      const envWithMissing = {
        ...validEnv,
        GROQ_API_KEY: undefined,
        GROQ_API_KEY_FILE: "/path/that/does/not/exist/at/all/secret.txt",
      };

      expect(() => validateEnv(envWithMissing)).toThrow(
        /Failed to read secret for GROQ_API_KEY from GROQ_API_KEY_FILE/,
      );
    });

    it("rejects startup when ENCRYPTION_ENABLED is true without ENCRYPTION_KEY (#2016)", () => {
      const envWithEncryptionNoKey = {
        ...validEnv,
        ENCRYPTION_ENABLED: "true",
      };

      expect(() => validateEnv(envWithEncryptionNoKey)).toThrow(
        /ENCRYPTION_KEY is required when encryption is enabled/,
      );
    });

    it("accepts startup when ENCRYPTION_ENABLED is true with ENCRYPTION_KEY (#2016)", () => {
      const envWithEncryptionAndKey = {
        ...validEnv,
        ENCRYPTION_ENABLED: "true",
        ENCRYPTION_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      };

      const result = validateEnv(envWithEncryptionAndKey);
      expect(result.ENCRYPTION_ENABLED).toBe("true");
      expect(result.ENCRYPTION_KEY).toBe(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      );
    });

    it("resolves ENCRYPTION_KEY from ENCRYPTION_KEY_FILE when encryption is enabled (#2016)", () => {
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-encryption-test-"));
      try {
        const keyFile = path.join(tempDir, "encryption_key.txt");
        const keyVal = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        fs.writeFileSync(keyFile, `${keyVal}\n`, "utf8");

        const envWithKeyFile = {
          ...validEnv,
          ENCRYPTION_ENABLED: "true",
          ENCRYPTION_KEY_FILE: keyFile,
        };

        const result = validateEnv(envWithKeyFile);
        expect(result.ENCRYPTION_KEY).toBe(keyVal);
      } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    });
  });

  describe("Graceful shutdown timeout configuration (#2547)", () => {
    it("accepts positive integer SHUTDOWN_GRACE_PERIOD_MS and WORKER_SHUTDOWN_TIMEOUT_MS", () => {
      const result = validateEnv({
        ...validEnv,
        SHUTDOWN_GRACE_PERIOD_MS: "15000",
        SERVER_SHUTDOWN_TIMEOUT_MS: "20000",
        WORKER_SHUTDOWN_TIMEOUT_MS: "25000",
      });
      expect(result.SHUTDOWN_GRACE_PERIOD_MS).toBe("15000");
      expect(result.SERVER_SHUTDOWN_TIMEOUT_MS).toBe("20000");
      expect(result.WORKER_SHUTDOWN_TIMEOUT_MS).toBe("25000");
    });

    it("rejects non-positive SHUTDOWN_GRACE_PERIOD_MS", () => {
      expect(() =>
        validateEnv({
          ...validEnv,
          SHUTDOWN_GRACE_PERIOD_MS: "0",
        }),
      ).toThrow(/SHUTDOWN_GRACE_PERIOD_MS must be a positive integer \(milliseconds\)/);
    });
  });

  describe("MOCK_LLM configuration (#2548)", () => {
    it("allows MOCK_LLM=true with placeholder GROQ_API_KEY and valid latency", () => {
      const result = validateEnv({
        ...validEnv,
        MOCK_LLM: "true",
        MOCK_LLM_LATENCY_MS: "15",
      });
      expect(result.MOCK_LLM).toBe("true");
      expect(result.MOCK_LLM_LATENCY_MS).toBe("15");
    });

    it("rejects MOCK_LLM=true when GROQ_API_KEY resembles a live key", () => {
      expect(() =>
        validateEnv({
          ...validEnv,
          MOCK_LLM: "true",
          GROQ_API_KEY: "gsk_AbCdEfGhIjKlMnOpQrStUvWxYz123456",
        }),
      ).toThrow(/MOCK_LLM cannot be enabled when GROQ_API_KEY looks like a live key/);
    });

    it("rejects out-of-range MOCK_LLM_LATENCY_MS", () => {
      expect(() =>
        validateEnv({
          ...validEnv,
          MOCK_LLM_LATENCY_MS: "20000",
        }),
      ).toThrow(/MOCK_LLM_LATENCY_MS must be an integer between 0 and 10000/);
    });
  });

  describe("AI_MODEL Groq identifier validation (#2494)", () => {
    it("allows unset AI_MODEL to use default scan/fallback model catalog", () => {
      const parsed = validateEnv(validEnv);
      expect(parsed.AI_MODEL).toBeUndefined();
    });

    it("accepts valid Groq model identifiers via existing AI_MODEL", () => {
      const parsed = validateEnv({
        ...validEnv,
        AI_MODEL: "llama-3.3-70b-versatile",
      });
      expect(parsed.AI_MODEL).toBe("llama-3.3-70b-versatile");
    });

    it("fails fast on invalid Groq model identifiers in AI_MODEL", () => {
      expect(() =>
        validateEnv({
          ...validEnv,
          AI_MODEL: "invalid model name!",
        }),
      ).toThrow(/AI_MODEL must be a valid model identifier/);

      expect(() =>
        validateEnv({
          ...validEnv,
          AI_MODEL: "https://evil.example.test/model",
        }),
      ).toThrow(/AI_MODEL must be a valid model identifier/);
    });
  });

  describe("database, redis, grouping, and schema-docs synchronization (#2594)", () => {
    it("rejects malformed DATABASE_URL and DATABASE_POOL_URL without leaking credentials", () => {
      expect(() =>
        validateEnv({
          ...validEnv,
          DATABASE_URL: "not-a-postgres-url",
        }),
      ).toThrow(/DATABASE_URL must be a valid PostgreSQL connection URL/);

      expect(() =>
        validateEnv({
          ...validEnv,
          DATABASE_POOL_URL: "mysql://user:topsecretpassword@db.example.com:3306/app",
        }),
      ).toThrow(/DATABASE_POOL_URL must be a valid PostgreSQL connection URL/);

      const formatted = formatEnvErrors(
        [
          {
            code: "custom" as const,
            path: ["DATABASE_URL"],
            message: "Invalid postgres://admin:supersecretpw99@host/db",
          } as never,
        ],
        {
          DATABASE_URL: "postgres://admin:supersecretpw99@host/db",
        },
      );
      expect(formatted).not.toContain("supersecretpw99");
      expect(formatted).toContain("[value redacted]");
    });

    it("rejects whitespace-only webhook secret and validates optional URL/enum fields", () => {
      expect(() =>
        validateEnv({
          ...validEnv,
          GITHUB_WEBHOOK_SECRET: "   ",
        }),
      ).toThrow(/GITHUB_WEBHOOK_SECRET is required/);

      expect(() =>
        validateEnv({
          ...validEnv,
          REDIS_URL: "http://not-redis-protocol:6379",
        }),
      ).toThrow(/REDIS_URL must be a valid URL/);

      expect(() =>
        validateEnv({
          ...validEnv,
          LOG_LEVEL: "loudest",
        }),
      ).toThrow(/LOG_LEVEL must be one of/);

      const withEmptyOptionals = validateEnv({
        ...validEnv,
        REDIS_URL: "",
        UPSTASH_REDIS_REST_URL: "",
        GITHUB_APP_URL: "",
        DB_POOL_MAX: "15",
        LOG_LEVEL: "info",
      });
      expect(withEmptyOptionals.REDIS_URL).toBeUndefined();
      expect(withEmptyOptionals.UPSTASH_REDIS_REST_URL).toBeUndefined();
      expect(withEmptyOptionals.GITHUB_APP_URL).toBeUndefined();
      expect(withEmptyOptionals.DB_POOL_MAX).toBe("15");
    });

    it("groups missing required variables separately from malformed variables", () => {
      const rest = { ...validEnv } as Record<string, string | undefined>;
      delete rest.GITHUB_WEBHOOK_SECRET;
      try {
        validateEnv({
          ...rest,
          AUTH_URL: "invalid-url",
        });
        expect.fail("Should have thrown");
      } catch (err) {
        const msg = (err as Error).message;
        expect(msg).toContain("Missing required variables:");
        expect(msg).toContain("GITHUB_WEBHOOK_SECRET");
        expect(msg).toContain("Invalid or malformed variables:");
        expect(msg).toContain("AUTH_URL");
      }
    });

    it("marks sensitive environment variable names consistently", () => {
      expect(isSecretEnvVar("GITHUB_WEBHOOK_SECRET")).toBe(true);
      expect(isSecretEnvVar("DATABASE_URL")).toBe(true);
      expect(isSecretEnvVar("REDIS_URL")).toBe(true);
      expect(isSecretEnvVar("OVSX_PAT")).toBe(true);
      expect(isSecretEnvVar("PRIVATE_KEY_PASSWORD")).toBe(true);
      expect(isSecretEnvVar("JETBRAINS_MARKETPLACE_TOKEN")).toBe(true);
      expect(isSecretEnvVar("AUTH_URL")).toBe(false);
    });

    it("keeps .env.example and docs/environment-variables.md in sync with envSchema", () => {
      for (const key of ENV_SCHEMA_KEYS) {
        expect(ENV_VAR_DOCS[key]).toBeDefined();
      }

      const repoRoot = path.resolve(__dirname, "../..");
      const envExampleContent = fs.readFileSync(path.join(repoRoot, ".env.example"), "utf8");
      const { missingInExample, unknownInExample } =
        checkEnvExampleMatchesSchema(envExampleContent);

      expect(missingInExample).toEqual([]);
      expect(unknownInExample).toEqual([]);

      const docsContent = fs
        .readFileSync(path.join(repoRoot, "docs/environment-variables.md"), "utf8")
        .replace(/\r\n/g, "\n");
      expect(docsContent).toBe(generateEnvDocsMarkdown());
    });
  });
});
