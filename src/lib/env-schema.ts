import { z } from "zod";
import { isValidGroqModelName } from "./scanner/detection-limits";
import { DEFAULT_SECRET_VARS } from "./secret-config";

export const SECRET_ENV_VARS = new Set([
  ...DEFAULT_SECRET_VARS,
  ...DEFAULT_SECRET_VARS.map((v) => `${v}_FILE`),
]);

const SECRET_KEY_NAME_REGEX =
  /secret|key|token|password|pass|database_url|database_pool_url|redis_url|encryption|_pat$/i;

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
    GROQ_API_KEY: z.string().optional(),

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
    WEBHOOK_RECOVERY_ENABLED: optionalBooleanStringSchema("WEBHOOK_RECOVERY_ENABLED"),
    WEBHOOK_RECOVERY_INTERVAL_MS: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const num = Number(val.trim());
          return Number.isInteger(num) && num >= 10_000 && num <= 86_400_000;
        },
        {
          message: "WEBHOOK_RECOVERY_INTERVAL_MS must be an integer between 10000 and 86400000",
        },
      ),
    WEBHOOK_RECOVERY_WINDOW_MINUTES: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const num = Number(val.trim());
          return Number.isInteger(num) && num >= 1 && num <= 4_320;
        },
        {
          message: "WEBHOOK_RECOVERY_WINDOW_MINUTES must be an integer between 1 and 4320",
        },
      ),
    WEBHOOK_RECOVERY_MAX_ATTEMPTS: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const num = Number(val.trim());
          return Number.isInteger(num) && num >= 1 && num <= 10;
        },
        {
          message: "WEBHOOK_RECOVERY_MAX_ATTEMPTS must be an integer between 1 and 10",
        },
      ),
    WEBHOOK_RECOVERY_MAX_PER_RUN: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const num = Number(val.trim());
          return Number.isInteger(num) && num >= 1 && num <= 500;
        },
        {
          message: "WEBHOOK_RECOVERY_MAX_PER_RUN must be an integer between 1 and 500",
        },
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
    GLOBAL_MONTHLY_TOKEN_BUDGET: positiveIntStringSchema("GLOBAL_MONTHLY_TOKEN_BUDGET", "tokens"),
    DEFAULT_MONTHLY_TOKEN_BUDGET: positiveIntStringSchema("DEFAULT_MONTHLY_TOKEN_BUDGET", "tokens"),
    TOKEN_BUDGET_WARNING_PERCENT: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const num = Number(val.trim());
          return Number.isInteger(num) && num >= 1 && num <= 99;
        },
        {
          message: "TOKEN_BUDGET_WARNING_PERCENT must be an integer between 1 and 99",
        },
      ),
    AI_SELF_HOSTED_ONLY: optionalBooleanStringSchema("AI_SELF_HOSTED_ONLY"),
    AI_DISABLE_EXTERNAL_CALLS: optionalBooleanStringSchema("AI_DISABLE_EXTERNAL_CALLS"),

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
    SECUREFLOW_AI_PATCH_SUGGESTIONS: optionalBooleanStringSchema("SECUREFLOW_AI_PATCH_SUGGESTIONS"),
    SECUREFLOW_AI_PATCH_MAX_CALLS: z
      .string()
      .optional()
      .refine(
        (val) => {
          if (val === undefined || val.trim() === "") return true;
          const n = Number(val.trim());
          return Number.isInteger(n) && n >= 0;
        },
        { message: "SECUREFLOW_AI_PATCH_MAX_CALLS must be a non-negative integer" },
      ),

    // IDE Extension & Plugin Publishing
    OVSX_PAT: z.string().optional(),
    PRIVATE_KEY_PASSWORD: z.string().optional(),
    JETBRAINS_MARKETPLACE_TOKEN: z.string().optional(),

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

    // Optional OpenTelemetry Distributed Tracing (#1897, #3208)
    OTEL_EXPORTER_OTLP_ENDPOINT: optionalUrlSchema("OTEL_EXPORTER_OTLP_ENDPOINT", [
      "http:",
      "https:",
    ]),
    OTEL_SERVICE_NAME: z.string().optional(),
    OTEL_SDK_DISABLED: optionalBooleanStringSchema("OTEL_SDK_DISABLED"),
    OTEL_TRACING_ENABLED: optionalBooleanStringSchema("OTEL_TRACING_ENABLED"),
  })
  .superRefine((data, ctx) => {
    for (const issue of getConditionalEnvIssues(data as Record<string, string | undefined>)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: issue.path,
        message: issue.message,
      });
    }
  });

/**
 * Evaluates cross-field environment rules so both `envSchema.superRefine` and `validateEnv`
 * report missing conditional variables even when base object fields also fail validation.
 */
export function getConditionalEnvIssues(
  data: Record<string, string | undefined>,
): Array<{ path: string[]; message: string }> {
  const issues: Array<{ path: string[]; message: string }> = [];
  const provider = data.AI_PROVIDER?.trim().toLowerCase() || "groq";
  const selfHostedOnly =
    data.AI_SELF_HOSTED_ONLY?.trim().toLowerCase() === "true" ||
    data.AI_SELF_HOSTED_ONLY?.trim() === "1" ||
    data.AI_DISABLE_EXTERNAL_CALLS?.trim().toLowerCase() === "true" ||
    data.AI_DISABLE_EXTERNAL_CALLS?.trim() === "1";

  if (selfHostedOnly && (provider === "groq" || provider === "openai")) {
    issues.push({
      path: ["AI_PROVIDER"],
      message: `AI_PROVIDER="${provider}" is disallowed when AI_SELF_HOSTED_ONLY=true; choose ollama, vllm, or custom with AI_BASE_URL`,
    });
  }

  if (
    selfHostedOnly &&
    provider === "custom" &&
    !data.AI_BASE_URL?.trim() &&
    !data.LOCAL_AI_URL?.trim()
  ) {
    issues.push({
      path: ["AI_BASE_URL"],
      message: "AI_BASE_URL is required for AI_PROVIDER=custom when AI_SELF_HOSTED_ONLY=true",
    });
  }

  if (
    provider === "groq" &&
    !selfHostedOnly &&
    (!data.GROQ_API_KEY || data.GROQ_API_KEY.trim() === "")
  ) {
    issues.push({
      path: ["GROQ_API_KEY"],
      message: "GROQ_API_KEY is required when AI_PROVIDER is groq",
    });
  }

  if (
    provider === "groq" &&
    data.AI_MODEL !== undefined &&
    data.AI_MODEL.trim().length > 0 &&
    !isValidGroqModelName(data.AI_MODEL)
  ) {
    issues.push({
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
    issues.push({
      path: ["ENCRYPTION_KEY"],
      message:
        "ENCRYPTION_KEY is required when encryption is enabled (ENCRYPTION_ENABLED=true). Specify ENCRYPTION_KEY or ENCRYPTION_KEY_FILE.",
    });
  }

  const mockLlmEnabled =
    data.MOCK_LLM?.trim().toLowerCase() === "true" || data.MOCK_LLM?.trim() === "1";
  if (mockLlmEnabled && /^gsk_[a-zA-Z0-9]{24,}$/.test(data.GROQ_API_KEY?.trim() ?? "")) {
    issues.push({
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
          issues.push({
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
          issues.push({
            path: ["GITHUB_WEB_URL"],
            message: "GITHUB_WEB_URL must use HTTPS in production",
          });
        }
      } catch {
        // Handled by URL schema
      }
    }
  }

  return issues;
}

export type Env = z.infer<typeof envSchema>;

export const ENV_SCHEMA_KEYS = Object.keys(envSchema.shape) as ReadonlyArray<keyof Env>;
