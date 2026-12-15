import { z } from "zod";
import { isValidGroqModelName } from "./scanner/detection-limits";
import { scrubCredentials } from "./redaction";
import {
  DEFAULT_SECRET_VARS,
  resolveFileSecrets,
  resolveSecretValue,
  trimTrailingNewline,
} from "./secret-config";

export const SECRET_ENV_VARS = new Set([
  ...DEFAULT_SECRET_VARS,
  ...DEFAULT_SECRET_VARS.map((v) => `${v}_FILE`),
]);

const SECRET_KEY_NAME_REGEX =
  /secret|key|token|password|pass|database_url|database_pool_url|redis_url|encryption/i;

export function isSecretEnvVar(varName: string): boolean {
  return (
    SECRET_ENV_VARS.has(varName) || varName.endsWith("_FILE") || SECRET_KEY_NAME_REGEX.test(varName)
  );
}

/**
 * Validates a PEM private key format with standard header and footer markers
 * and basic structure checks to catch corrupted or broken newlines early.
 */
const privateKeySchema = z
  .string({ error: "GITHUB_PRIVATE_KEY is required" })
  .min(1, "GITHUB_PRIVATE_KEY is required")
  .refine(
    (val) => {
      // Normalise literal \n strings if pasted into single-line env var
      const normalized = val.replace(/\\n/g, "\n").trim();
      // Must contain begin and end RSA/OPENSSH/PRIVATE KEY markers
      const hasBegin = /-----BEGIN (?:[A-Z0-9_-]+ )?PRIVATE KEY-----/.test(normalized);
      const hasEnd = /-----END (?:[A-Z0-9_-]+ )?PRIVATE KEY-----/.test(normalized);
      return hasBegin && hasEnd;
    },
    {
      message: "Invalid private key format: must contain valid BEGIN and END PRIVATE KEY markers",
    },
  );

const requiredNonEmptyString = (name: string) =>
  z
    .string({ error: `${name} is required` })
    .min(1, `${name} is required`)
    .refine((val) => val.trim().length > 0, {
      message: `${name} is required`,
    });

const databaseUrlSchema = (name: string) =>
  requiredNonEmptyString(name).refine(
    (val) => {
      try {
        const parsed = new URL(val.trim());
        return (
          (parsed.protocol === "postgres:" || parsed.protocol === "postgresql:") &&
          parsed.hostname.length > 0
        );
      } catch {
        return false;
      }
    },
    {
      message: `${name} must be a valid PostgreSQL connection URL (postgresql:// or postgres://)`,
    },
  );

const optionalUrlSchema = (name: string, allowedProtocols?: readonly string[]) =>
  z
    .string()
    .optional()
    .transform((val) => (val && val.trim() !== "" ? val.trim() : undefined))
    .refine(
      (val) => {
        if (!val) return true;
        try {
          const parsed = new URL(val);
          if (allowedProtocols && !allowedProtocols.includes(parsed.protocol)) {
            return false;
          }
          return parsed.hostname.length > 0;
        } catch {
          return false;
        }
      },
      {
        message: allowedProtocols
          ? `${name} must be a valid URL (${allowedProtocols.join(" or ")})`
          : `${name} must be a valid URL`,
      },
    );

const optionalBooleanStringSchema = (name: string) =>
  z
    .string()
    .optional()
    .refine(
      (val) => {
        if (val === undefined || val.trim() === "") return true;
        return ["true", "false", "1", "0"].includes(val.trim().toLowerCase());
      },
      {
        message: `${name} must be a boolean string (true, false, 1, or 0)`,
      },
    );

const positiveIntStringSchema = (label: string, unit: string = "days") =>
  z
    .string()
    .optional()
    .refine(
      (val) => {
        if (val === undefined || val.trim() === "") return true;
        const n = Number(val.trim());
        return Number.isInteger(n) && n > 0;
      },
      { message: `${label} must be a positive integer (${unit})` },
    );

export const envSchema = z
  .object({
    // Required
    DATABASE_URL: databaseUrlSchema("DATABASE_URL"),
    DATABASE_POOL_URL: databaseUrlSchema("DATABASE_POOL_URL"),
    GROQ_API_KEY: requiredNonEmptyString("GROQ_API_KEY"),

    GITHUB_APP_ID: requiredNonEmptyString("GITHUB_APP_ID"),
    GITHUB_WEBHOOK_SECRET: requiredNonEmptyString("GITHUB_WEBHOOK_SECRET"),
    GITHUB_PRIVATE_KEY: privateKeySchema,
    GITHUB_CLIENT_ID: requiredNonEmptyString("GITHUB_CLIENT_ID"),
    GITHUB_CLIENT_SECRET: requiredNonEmptyString("GITHUB_CLIENT_SECRET"),

    AUTH_SECRET: requiredNonEmptyString("AUTH_SECRET"),
    AUTH_URL: z
      .string({ error: "AUTH_URL is required" })
      .min(1, "AUTH_URL is required")
      .url("AUTH_URL must be a valid URL"),
    NEXT_PUBLIC_APP_URL: z
      .string({ error: "NEXT_PUBLIC_APP_URL is required" })
      .min(1, "NEXT_PUBLIC_APP_URL is required")
      .url("NEXT_PUBLIC_APP_URL must be a valid URL"),

    NODE_ENV: z.string().optional(),
    GITHUB_API_URL: z
      .string()
      .optional()
      .transform((val) => (val && val.trim() !== "" ? val.trim() : "https://api.github.com"))
      .pipe(z.string().url("GITHUB_API_URL must be a valid URL")),
    GITHUB_WEB_URL: z
      .string()
      .optional()
      .transform((val) => (val && val.trim() !== "" ? val.trim() : undefined))
      .pipe(z.string().url("GITHUB_WEB_URL must be a valid URL").optional()),
    ALLOW_INSECURE_LOCAL_GITHUB_API: optionalBooleanStringSchema("ALLOW_INSECURE_LOCAL_GITHUB_API"),

    // Optional
    DB_POOL_MAX: positiveIntStringSchema("DB_POOL_MAX", "connections"),
    GITHUB_WEBHOOK_MAX_BYTES: positiveIntStringSchema("GITHUB_WEBHOOK_MAX_BYTES", "bytes"),
    WEBHOOK_MAX_BYTES: positiveIntStringSchema("WEBHOOK_MAX_BYTES", "bytes"),
    WEBHOOK_ALLOW_UNBOUND_LEGACY_SIGNATURES: optionalBooleanStringSchema(
      "WEBHOOK_ALLOW_UNBOUND_LEGACY_SIGNATURES",
    ),
    GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED: optionalBooleanStringSchema(
      "GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED",
    ),
    GITHUB_WEBHOOK_META_URL: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (!val || val.trim() === "") return true;
          try {
            const parsed = new URL(val.trim());
            return parsed.protocol === "http:" || parsed.protocol === "https:";
          } catch {
            return false;
          }
        },
        {
          message: "GITHUB_WEBHOOK_META_URL must be a valid HTTP or HTTPS URL",
        },
      ),
    GITHUB_WEBHOOK_IP_REFRESH_INTERVAL_SECONDS: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const num = Number(val.trim());
          return Number.isInteger(num) && num >= 60;
        },
        {
          message: "GITHUB_WEBHOOK_IP_REFRESH_INTERVAL_SECONDS must be an integer >= 60",
        },
      ),
    WEBHOOK_REJECTION_ALERT_THRESHOLD: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const num = Number(val.trim());
          return Number.isInteger(num) && num >= 0;
        },
        {
          message:
            "WEBHOOK_REJECTION_ALERT_THRESHOLD must be a non-negative integer (0 disables alerts)",
        },
      ),
    WEBHOOK_REJECTION_ALERT_WINDOW_SECONDS: positiveIntStringSchema(
      "WEBHOOK_REJECTION_ALERT_WINDOW_SECONDS",
      "seconds",
    ),
    WEBHOOK_SECURITY_EVENT_MAX_PER_MINUTE: positiveIntStringSchema(
      "WEBHOOK_SECURITY_EVENT_MAX_PER_MINUTE",
      "events per minute",
    ),
    GITHUB_APP_URL: optionalUrlSchema("GITHUB_APP_URL", ["http:", "https:"]),
    ARMORIQ_API_KEY: z.string().optional(),
    ARMORIQ_PROOF_SIGNING_KEY: z.string().optional(),
    USER_ID: z.string().optional(),
    AGENT_ID: z.string().optional(),

    CSP_REPORT_ONLY: optionalBooleanStringSchema("CSP_REPORT_ONLY"),
    CSP_REPORT_URI: optionalUrlSchema("CSP_REPORT_URI", ["http:", "https:"]),

    REDIS_URL: optionalUrlSchema("REDIS_URL", ["redis:", "rediss:"]),
    UPSTASH_REDIS_REST_URL: optionalUrlSchema("UPSTASH_REDIS_REST_URL", ["http:", "https:"]),
    UPSTASH_REDIS_REST_TOKEN: z.string().optional(),

    TRUSTED_PROXY_HOP_COUNT: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const num = Number(val.trim());
          return Number.isInteger(num) && num >= 0 && num <= 100;
        },
        {
          message: "TRUSTED_PROXY_HOP_COUNT must be a non-negative integer (between 0 and 100)",
        },
      ),
    TRUSTED_PROXY_IPS: z.string().optional(),

    AI_PROVIDER: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (!val || val.trim() === "") return true;
          const normalized = val.toLowerCase().trim();
          return ["groq", "ollama", "vllm", "openai", "custom"].includes(normalized);
        },
        {
          message: "AI_PROVIDER must be one of: groq, ollama, vllm, openai, custom",
        },
      ),
    AI_MODEL: z
      .string()
      .optional()
      .refine((val) => val === undefined || val.trim().length > 0, {
        message: "AI_MODEL cannot be empty if specified",
      }),
    AI_MODEL_NAME: z.string().optional(),
    AI_BASE_URL: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (!val || val.trim() === "") return true;
          try {
            const parsed = new URL(val.trim());
            return parsed.protocol === "http:" || parsed.protocol === "https:";
          } catch {
            return false;
          }
        },
        {
          message: "AI_BASE_URL must be a valid HTTP or HTTPS URL",
        },
      ),
    REMEDIATION_PROVIDER: z.string().optional(),
    REMEDIATION_MODEL: z.string().optional(),
    REMEDIATION_BASE_URL: optionalUrlSchema("REMEDIATION_BASE_URL", ["http:", "https:"]),
    LOCAL_AI_URL: optionalUrlSchema("LOCAL_AI_URL", ["http:", "https:"]),
    LOCAL_AI_MODEL: z.string().optional(),
    LOCAL_AI_FALLBACK_MODELS: z.string().optional(),

    DIFF_CHUNK_MAX_CHARS: positiveIntStringSchema("DIFF_CHUNK_MAX_CHARS", "characters"),
    DIFF_FILE_MAX_CHARS: positiveIntStringSchema("DIFF_FILE_MAX_CHARS", "characters"),
    FINDING_SNIPPET_REDACT_DAYS: positiveIntStringSchema("FINDING_SNIPPET_REDACT_DAYS"),
    WEBHOOK_EVENT_RETENTION_DAYS: positiveIntStringSchema("WEBHOOK_EVENT_RETENTION_DAYS"),
    SCAN_RESULT_RETENTION_DAYS: positiveIntStringSchema("SCAN_RESULT_RETENTION_DAYS"),
    AUDIT_LOG_RETENTION_DAYS: positiveIntStringSchema("AUDIT_LOG_RETENTION_DAYS"),
    DATA_RETENTION_DAYS: positiveIntStringSchema("DATA_RETENTION_DAYS"),
    LOG_LEVEL: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (!val || val.trim() === "") return true;
          return ["debug", "info", "warn", "error", "silent", "verbose"].includes(
            val.trim().toLowerCase(),
          );
        },
        { message: "LOG_LEVEL must be one of: debug, info, warn, error, silent, verbose" },
      ),

    OUTBOUND_WEBHOOK_TIMEOUT_MS: positiveIntStringSchema(
      "OUTBOUND_WEBHOOK_TIMEOUT_MS",
      "milliseconds",
    ),
    OUTBOUND_WEBHOOK_MAX_RESPONSE_BYTES: positiveIntStringSchema(
      "OUTBOUND_WEBHOOK_MAX_RESPONSE_BYTES",
      "bytes",
    ),
    OUTBOUND_WEBHOOK_ALLOWED_HOSTS: z.string().optional(),
    OUTBOUND_WEBHOOK_ALLOW_INSECURE_HTTP: optionalBooleanStringSchema(
      "OUTBOUND_WEBHOOK_ALLOW_INSECURE_HTTP",
    ),
    OUTBOUND_WEBHOOK_ALLOW_PRIVATE_NETWORKS: optionalBooleanStringSchema(
      "OUTBOUND_WEBHOOK_ALLOW_PRIVATE_NETWORKS",
    ),
    ELEVENLABS_API_KEY: z.string().optional(),
    ELEVENLABS_VOICE_ID_DEFAULT: z.string().optional(),
    ELEVENLABS_VOICE_ID_ALERT: z.string().optional(),
    ELEVENLABS_VOICE_ID_HEIST: z.string().optional(),
    ELEVENLABS_MODEL_ID: z.string().optional(),
    AUDIO_CACHE_TTL_SECONDS: positiveIntStringSchema("AUDIO_CACHE_TTL_SECONDS", "seconds"),
    SCAN_CACHE_TTL_SECONDS: positiveIntStringSchema("SCAN_CACHE_TTL_SECONDS", "seconds"),
    LLM_CACHE_TTL_SECONDS: positiveIntStringSchema("LLM_CACHE_TTL_SECONDS", "seconds"),
    NEXT_PUBLIC_MOCK_AUTH: optionalBooleanStringSchema("NEXT_PUBLIC_MOCK_AUTH"),
    ALLOW_MOCK_AUTH: optionalBooleanStringSchema("ALLOW_MOCK_AUTH"),
    SESSION_IDLE_TIMEOUT_SECONDS: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const num = Number(val.trim());
          return Number.isInteger(num) && num >= 10;
        },
        { message: "SESSION_IDLE_TIMEOUT_SECONDS must be an integer >= 10" },
      ),
    SESSION_IDLE_WARNING_SECONDS: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const num = Number(val.trim());
          return Number.isInteger(num) && num >= 1;
        },
        { message: "SESSION_IDLE_WARNING_SECONDS must be a positive integer" },
      ),
    SHUTDOWN_GRACE_PERIOD_MS: positiveIntStringSchema("SHUTDOWN_GRACE_PERIOD_MS", "milliseconds"),
    SERVER_SHUTDOWN_TIMEOUT_MS: positiveIntStringSchema(
      "SERVER_SHUTDOWN_TIMEOUT_MS",
      "milliseconds",
    ),
    WORKER_SHUTDOWN_TIMEOUT_MS: positiveIntStringSchema(
      "WORKER_SHUTDOWN_TIMEOUT_MS",
      "milliseconds",
    ),
    MOCK_LLM: optionalBooleanStringSchema("MOCK_LLM"),
    MOCK_LLM_LATENCY_MS: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const n = Number(val.trim());
          return Number.isInteger(n) && n >= 0 && n <= 10_000;
        },
        { message: "MOCK_LLM_LATENCY_MS must be an integer between 0 and 10000" },
      ),

    // Finding age targets (days). Must be positive integers when set.
    FINDING_AGE_TARGET_CRITICAL: positiveIntStringSchema("FINDING_AGE_TARGET_CRITICAL"),
    FINDING_AGE_TARGET_HIGH: positiveIntStringSchema("FINDING_AGE_TARGET_HIGH"),
    FINDING_AGE_TARGET_MEDIUM: positiveIntStringSchema("FINDING_AGE_TARGET_MEDIUM"),
    FINDING_AGE_TARGET_LOW: positiveIntStringSchema("FINDING_AGE_TARGET_LOW"),
    FINDING_AGE_TARGET_INFO: positiveIntStringSchema("FINDING_AGE_TARGET_INFO"),

    // Weekly Security Digest & Mailing (Brevo / SMTP) (#1788)
    BREVO_API_KEY: z.string().optional(),
    BREVO_SENDER_EMAIL: z.string().optional(),
    BREVO_SENDER_NAME: z.string().optional(),
    WEEKLY_DIGEST_SCHEDULE: z.string().optional(),
    SMTP_HOST: z.string().optional(),
    SMTP_PORT: positiveIntStringSchema("SMTP_PORT", "port"),
    SMTP_USER: z.string().optional(),
    SMTP_PASS: z.string().optional(),
    SMTP_FROM: z.string().optional(),
    SMTP_SECURE: optionalBooleanStringSchema("SMTP_SECURE"),

    // File-based secret variants (#1893)
    DATABASE_URL_FILE: z.string().optional(),
    DATABASE_POOL_URL_FILE: z.string().optional(),
    GROQ_API_KEY_FILE: z.string().optional(),
    GITHUB_WEBHOOK_SECRET_FILE: z.string().optional(),
    GITHUB_PRIVATE_KEY_FILE: z.string().optional(),
    GITHUB_CLIENT_SECRET_FILE: z.string().optional(),
    AUTH_SECRET_FILE: z.string().optional(),
    ARMORIQ_API_KEY_FILE: z.string().optional(),
    ARMORIQ_PROOF_SIGNING_KEY_FILE: z.string().optional(),
    UPSTASH_REDIS_REST_TOKEN_FILE: z.string().optional(),
    ELEVENLABS_API_KEY_FILE: z.string().optional(),
    BREVO_API_KEY_FILE: z.string().optional(),
    SMTP_PASS_FILE: z.string().optional(),
    REDIS_URL_FILE: z.string().optional(),

    // Finding Encryption at Rest (#2016)
    ENCRYPTION_ENABLED: z.string().optional(),
    FINDINGS_ENCRYPTION_ENABLED: z.string().optional(),
    ENCRYPTION_KEY: z.string().optional(),
    ENCRYPTION_KEY_ID: z.string().optional(),
    ENCRYPTION_KEY_FILE: z.string().optional(),
    ENCRYPTION_KEYS: z.string().optional(),
    ENCRYPTION_KEYS_FILE: z.string().optional(),
  })
  .superRefine((data, ctx) => {
    const provider = data.AI_PROVIDER?.trim().toLowerCase() || "groq";
    if (
      provider === "groq" &&
      data.AI_MODEL !== undefined &&
      data.AI_MODEL.trim().length > 0 &&
      !isValidGroqModelName(data.AI_MODEL)
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["AI_MODEL"],
        message:
          "AI_MODEL must be a valid model identifier (e.g. openai/gpt-oss-20b or llama-3.3-70b-versatile)",
      });
    }

    const encryptionEnabled =
      data.ENCRYPTION_ENABLED === "true" ||
      data.ENCRYPTION_ENABLED === "1" ||
      data.FINDINGS_ENCRYPTION_ENABLED === "true" ||
      data.FINDINGS_ENCRYPTION_ENABLED === "1";

    if (encryptionEnabled && (!data.ENCRYPTION_KEY || data.ENCRYPTION_KEY.trim() === "")) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["ENCRYPTION_KEY"],
        message:
          "ENCRYPTION_KEY is required when encryption is enabled (ENCRYPTION_ENABLED=true). Specify ENCRYPTION_KEY or ENCRYPTION_KEY_FILE.",
      });
    }

    const mockLlmEnabled =
      data.MOCK_LLM?.trim().toLowerCase() === "true" || data.MOCK_LLM?.trim() === "1";
    if (mockLlmEnabled && /^gsk_[a-zA-Z0-9]{24,}$/.test(data.GROQ_API_KEY?.trim() ?? "")) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["MOCK_LLM"],
        message:
          "MOCK_LLM cannot be enabled when GROQ_API_KEY looks like a live key. Use a synthetic placeholder key for load testing.",
      });
    }

    const isProduction = (data.NODE_ENV ?? process.env.NODE_ENV) === "production";
    if (isProduction) {
      if (data.GITHUB_API_URL) {
        try {
          const u = new URL(data.GITHUB_API_URL);
          if (u.protocol !== "https:") {
            ctx.addIssue({
              code: z.ZodIssueCode.custom,
              path: ["GITHUB_API_URL"],
              message: "GITHUB_API_URL must use HTTPS in production",
            });
          }
        } catch {
          // Handled by URL schema
        }
      }

      if (data.GITHUB_WEB_URL) {
        try {
          const u = new URL(data.GITHUB_WEB_URL);
          if (u.protocol !== "https:") {
            ctx.addIssue({
              code: z.ZodIssueCode.custom,
              path: ["GITHUB_WEB_URL"],
              message: "GITHUB_WEB_URL must use HTTPS in production",
            });
          }
        } catch {
          // Handled by URL schema
        }
      }
    }
  });

export type Env = z.infer<typeof envSchema>;

export const ENV_SCHEMA_KEYS = Object.keys(envSchema.shape) as ReadonlyArray<keyof Env>;

function scrubIssueMessage(message: string, source: Record<string, string | undefined>): string {
  const secretValues: string[] = [];
  for (const [key, val] of Object.entries(source)) {
    if (typeof val === "string" && val.trim().length >= 4 && isSecretEnvVar(key)) {
      secretValues.push(val.trim());
    }
  }
  return scrubCredentials(message, { configuredSecrets: secretValues });
}

/**
 * Format validation issues into grouped missing vs malformed sections without ever printing secret values.
 */
export function formatEnvErrors(
  issues: z.ZodIssue[],
  source: Record<string, string | undefined>,
): string {
  const missingLines: string[] = [];
  const invalidLines: string[] = [];
  const seen = new Set<string>();

  for (const issue of issues) {
    const varName = issue.path.join(".") || "ENV";
    const dedupeKey = `${varName}:${issue.message}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    const rawValue = source[varName];
    const isEmpty = rawValue === undefined || rawValue.trim() === "";
    const isMissing =
      isEmpty &&
      (issue.code === "invalid_type" ||
        issue.code === "too_small" ||
        /is required/i.test(issue.message));

    const safeMessage = scrubIssueMessage(issue.message, source);
    const line = isSecretEnvVar(varName)
      ? `  - ${varName}: ${safeMessage} [value redacted]`
      : `  - ${varName}: ${safeMessage}`;

    if (isMissing) {
      missingLines.push(line);
    } else {
      invalidLines.push(line);
    }
  }

  const sections: string[] = [];
  if (missingLines.length > 0) {
    sections.push(`Missing required variables:\n${missingLines.join("\n")}`);
  }
  if (invalidLines.length > 0) {
    sections.push(`Invalid or malformed variables:\n${invalidLines.join("\n")}`);
  }
  return sections.join("\n\n");
}

export function validateEnv(source: Record<string, string | undefined> = process.env): Env {
  // Resolve file-based secrets (<NAME>_FILE -> <NAME>) before validating schema (#1893)
  resolveFileSecrets(source, {
    mutateProcessEnv: source === process.env,
  });

  const result = envSchema.safeParse(source);

  if (!result.success) {
    const errorDetails = formatEnvErrors(result.error.issues, source);
    const message = scrubIssueMessage(
      `❌ Invalid environment configuration. The server failed to start because the following environment variables are missing or malformed:\n${errorDetails}\n\nPlease check your .env file or environment settings.`,
      source,
    );

    // Ensure error output never leaks secrets
    throw new Error(message);
  }

  return result.data;
}

export { DEFAULT_SECRET_VARS, resolveFileSecrets, resolveSecretValue, trimTrailingNewline };

const isTest =
  process.env.NODE_ENV === "test" ||
  process.env.VITEST === "true" ||
  process.env.SKIP_ENV_VALIDATION === "true";

export const env: Env = isTest ? (process.env as unknown as Env) : validateEnv();

export function getEnv(): Env {
  return env;
}
