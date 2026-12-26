import { ENV_SCHEMA_KEYS, isSecretEnvVar, type Env } from "./env-schema";

export type EnvVarGroup =
  | "Database"
  | "GitHub App & Webhooks"
  | "Authentication & Security"
  | "AI & Scanning"
  | "Redis & Caching"
  | "Outbound Webhooks & Voice"
  | "Notifications & Digest"
  | "Operations & Retention"
  | "Secret Files (_FILE)";

export interface EnvVarDoc {
  group: EnvVarGroup;
  required: boolean;
  secret: boolean;
  defaultValue?: string;
  example: string;
  description: string;
  /** True for runtime/alias/_FILE vars intentionally optional in `.env.example`. */
  omitFromExample?: boolean;
}

const GROUP_ORDER: readonly EnvVarGroup[] = [
  "Database",
  "GitHub App & Webhooks",
  "Authentication & Security",
  "AI & Scanning",
  "Redis & Caching",
  "Outbound Webhooks & Voice",
  "Notifications & Digest",
  "Operations & Retention",
  "Secret Files (_FILE)",
];

/**
 * Exhaustive documentation registry typed against `keyof Env` so every variable
 * in `envSchema` (`src/lib/env.ts`) stays documented and synchronized.
 */
export const ENV_VAR_DOCS: Record<keyof Env, EnvVarDoc> = {
  DATABASE_URL: {
    group: "Database",
    required: true,
    secret: true,
    example: "postgresql://user:password@localhost:5432/secureflow?sslmode=require",
    description:
      "Primary PostgreSQL connection URL used for Prisma migrations and direct DB access.",
  },
  DATABASE_POOL_URL: {
    group: "Database",
    required: true,
    secret: true,
    example: "postgresql://user:password@pooler.example.com:5432/secureflow?sslmode=require",
    description: "Pooled PostgreSQL connection URL preferred for runtime queries.",
  },
  DB_POOL_MAX: {
    group: "Database",
    required: false,
    secret: false,
    defaultValue: "10",
    example: "10",
    description: "Maximum connections per PostgreSQL pool instance.",
  },

  GITHUB_APP_ID: {
    group: "GitHub App & Webhooks",
    required: true,
    secret: false,
    example: "123456",
    description: "Numeric GitHub App identifier.",
  },
  GITHUB_WEBHOOK_SECRET: {
    group: "GitHub App & Webhooks",
    required: true,
    secret: true,
    example: "your_webhook_secret",
    description: "Webhook HMAC-SHA256 shared secret (supports comma-separated rotation list).",
  },
  GITHUB_PRIVATE_KEY: {
    group: "GitHub App & Webhooks",
    required: true,
    secret: true,
    example: "-----BEGIN RSA PRIVATE KEY-----\\n...\\n-----END RSA PRIVATE KEY-----",
    description: "PEM private key for the GitHub App (supports literal \\n escapes).",
  },
  GITHUB_CLIENT_ID: {
    group: "GitHub App & Webhooks",
    required: true,
    secret: false,
    example: "Iv1.your_client_id",
    description: "GitHub OAuth App / GitHub App client ID.",
  },
  GITHUB_CLIENT_SECRET: {
    group: "GitHub App & Webhooks",
    required: true,
    secret: true,
    example: "your_oauth_client_secret",
    description: "GitHub OAuth App / GitHub App client secret.",
  },
  GITHUB_API_URL: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "https://api.github.com",
    example: "https://api.github.com",
    description: "GitHub REST API base URL (HTTPS required in production).",
  },
  GITHUB_WEB_URL: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "https://github.com",
    example: "https://github.com",
    description: "GitHub web base URL for Enterprise Server links (HTTPS required in production).",
  },
  ALLOW_INSECURE_LOCAL_GITHUB_API: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Permit plain HTTP loopback GitHub API URLs for local testing.",
    omitFromExample: true,
  },
  GITHUB_APP_URL: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    example: "https://github.com/apps/secureflow",
    description: "Public installation URL for the GitHub App.",
  },
  GITHUB_WEBHOOK_MAX_BYTES: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "5242880",
    example: "5242880",
    description: "Maximum accepted GitHub webhook payload size in bytes.",
  },
  WEBHOOK_MAX_BYTES: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "1048576",
    example: "1048576",
    description: "Maximum accepted generic webhook payload size in bytes.",
  },
  WEBHOOK_ALLOW_UNBOUND_LEGACY_SIGNATURES: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Allow legacy unbound webhook signature verification during migration.",
  },
  GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Restrict GitHub webhook requests to GitHub meta hook IP ranges.",
  },
  GITHUB_WEBHOOK_META_URL: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "https://api.github.com/meta",
    example: "https://api.github.com/meta",
    description: "Endpoint used to fetch GitHub webhook source CIDR ranges.",
  },
  GITHUB_WEBHOOK_IP_REFRESH_INTERVAL_SECONDS: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "3600",
    example: "3600",
    description: "Refresh interval (>= 60 seconds) for cached GitHub webhook IP allowlists.",
  },
  WEBHOOK_REJECTION_ALERT_THRESHOLD: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "10",
    example: "10",
    description:
      "Number of rejected GitHub webhook signatures within the alert window that raises an alert (0 disables alerts).",
  },
  WEBHOOK_REJECTION_ALERT_WINDOW_SECONDS: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "300",
    example: "300",
    description:
      "Sliding window in seconds used to count rejected GitHub webhook signatures for alerting.",
  },
  WEBHOOK_SECURITY_EVENT_MAX_PER_MINUTE: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "60",
    example: "60",
    description:
      "Maximum webhook security events persisted to Postgres per minute to prevent database flooding.",
  },
  WEBHOOK_RECOVERY_ENABLED: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "true",
    example: "true",
    description:
      "Enable scheduled background recovery of failed GitHub App webhook deliveries missed during outages.",
  },
  WEBHOOK_RECOVERY_INTERVAL_MS: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "300000",
    example: "300000",
    description:
      "Polling interval in milliseconds (10000-86400000) for checking failed GitHub App webhook deliveries.",
  },
  WEBHOOK_RECOVERY_WINDOW_MINUTES: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "120",
    example: "120",
    description:
      "Lookback window in minutes (1-4320) for recovering failed GitHub App webhook deliveries.",
  },
  WEBHOOK_RECOVERY_MAX_ATTEMPTS: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "3",
    example: "3",
    description:
      "Maximum number of automatic redelivery requests issued per failed GitHub webhook delivery ID.",
  },
  WEBHOOK_RECOVERY_MAX_PER_RUN: {
    group: "GitHub App & Webhooks",
    required: false,
    secret: false,
    defaultValue: "25",
    example: "25",
    description:
      "Maximum number of failed webhook deliveries requested for redelivery during a single recovery sweep.",
  },

  AUTH_SECRET: {
    group: "Authentication & Security",
    required: true,
    secret: true,
    example: "replace_with_32_byte_random_secret",
    description: "NextAuth / Auth.js session signing and encryption secret.",
  },
  AUTH_URL: {
    group: "Authentication & Security",
    required: true,
    secret: false,
    example: "http://localhost:9002",
    description: "Canonical base URL for authentication callbacks.",
  },
  NEXT_PUBLIC_APP_URL: {
    group: "Authentication & Security",
    required: true,
    secret: false,
    example: "http://localhost:9002",
    description: "Public application origin URL exposed to frontend pages and links.",
  },
  NEXT_PUBLIC_MOCK_AUTH: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Enable mock authentication UI in local/dev test environments only.",
  },
  ALLOW_MOCK_AUTH: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Server flag permitting mock authentication providers outside production.",
  },
  TRUSTED_PROXY_HOP_COUNT: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    defaultValue: "0",
    example: "1",
    description: "Number of trusted reverse proxies (0-100) for extracting client IP.",
  },
  TRUSTED_PROXY_IPS: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    example: "",
    description: "Comma-separated trusted proxy IP addresses or IPv4 CIDRs.",
  },
  CSP_REPORT_ONLY: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Serve Content-Security-Policy in report-only mode when true.",
  },
  CSP_REPORT_URI: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    example: "",
    description: "Optional endpoint URL to receive Content-Security-Policy violation reports.",
  },
  SESSION_IDLE_TIMEOUT_SECONDS: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    defaultValue: "1800",
    example: "1800",
    description: "Idle session timeout in seconds (>= 10).",
  },
  SESSION_IDLE_WARNING_SECONDS: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    defaultValue: "60",
    example: "60",
    description: "Seconds before idle expiration to warn the user (>= 1).",
  },
  ENCRYPTION_ENABLED: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Enable AES-256-GCM finding snippet encryption at rest.",
  },
  FINDINGS_ENCRYPTION_ENABLED: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    example: "false",
    description: "Legacy alias for ENCRYPTION_ENABLED.",
    omitFromExample: true,
  },
  ENCRYPTION_KEY: {
    group: "Authentication & Security",
    required: false,
    secret: true,
    example: "",
    description: "64-hex-character encryption key (required when ENCRYPTION_ENABLED=true).",
  },
  ENCRYPTION_KEY_ID: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    example: "v1",
    description: "Key identifier used to tag encrypted finding records during key rotation.",
  },
  ENCRYPTION_KEYS: {
    group: "Authentication & Security",
    required: false,
    secret: true,
    example: "",
    description:
      "Comma-separated or JSON map of keyId:hexKey pairs for decrypting rotated findings.",
  },
  ARMORIQ_API_KEY: {
    group: "Authentication & Security",
    required: false,
    secret: true,
    example: "",
    description: "ArmorIQ policy/verification API key.",
  },
  ARMORIQ_PROOF_SIGNING_KEY: {
    group: "Authentication & Security",
    required: false,
    secret: true,
    example: "",
    description: "Signing secret for ArmorIQ remediation authorization proofs.",
  },
  USER_ID: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    example: "",
    description: "Optional ArmorIQ operator user identifier.",
  },
  AGENT_ID: {
    group: "Authentication & Security",
    required: false,
    secret: false,
    example: "",
    description: "Optional ArmorIQ agent identifier.",
  },

  GROQ_API_KEY: {
    group: "AI & Scanning",
    required: false,
    secret: true,
    example: "gsk_your_actual_api_key_here",
    description:
      "Groq API key required when `AI_PROVIDER=groq` (optional when using self-hosted `ollama`, `vllm`, or `custom`).",
  },
  AI_PROVIDER: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "groq",
    example: "groq",
    description: "AI provider (`groq`, `ollama`, `vllm`, `openai`, or `custom`).",
  },
  AI_MODEL: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "openai/gpt-oss-20b",
    example: "openai/gpt-oss-20b",
    description: "Primary AI model identifier.",
  },
  AI_MODEL_NAME: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    example: "openai/gpt-oss-20b",
    description: "Legacy alias for AI_MODEL.",
    omitFromExample: true,
  },
  AI_BASE_URL: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    example: "",
    description: "Optional OpenAI-compatible AI endpoint URL (HTTP/HTTPS).",
  },
  REMEDIATION_PROVIDER: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    example: "groq",
    description: "Legacy alias for AI_PROVIDER.",
    omitFromExample: true,
  },
  REMEDIATION_MODEL: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    example: "openai/gpt-oss-20b",
    description: "Legacy alias for AI_MODEL.",
    omitFromExample: true,
  },
  REMEDIATION_BASE_URL: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    example: "",
    description: "Legacy alias for AI_BASE_URL.",
    omitFromExample: true,
  },
  LOCAL_AI_URL: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    example: "",
    description: "Local vLLM/Ollama OpenAI-compatible inference base URL.",
  },
  LOCAL_AI_MODEL: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "llama3",
    example: "llama3",
    description: "Model name served by the local inference endpoint.",
  },
  LOCAL_AI_FALLBACK_MODELS: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    example: "",
    description: "Comma-separated fallback local AI models.",
  },
  GLOBAL_MONTHLY_TOKEN_BUDGET: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    example: "",
    description:
      "Optional global aggregate monthly LLM token cap across all installations (empty = unlimited).",
  },
  DEFAULT_MONTHLY_TOKEN_BUDGET: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    example: "",
    description:
      "Optional default monthly LLM token budget per installation when no per-installation limit is configured (empty = unlimited).",
  },
  TOKEN_BUDGET_WARNING_PERCENT: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "80",
    example: "80",
    description:
      "Percentage of monthly LLM token budget (1-99) at which warning alerts and audit logs are triggered.",
  },
  AI_SELF_HOSTED_ONLY: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description:
      "Set to `true` to disable all external/third-party AI calls at startup and runtime (blocks `groq` and `openai`, allowing only self-hosted endpoints).",
  },
  AI_DISABLE_EXTERNAL_CALLS: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Alias for `AI_SELF_HOSTED_ONLY`.",
    omitFromExample: true,
  },
  DIFF_CHUNK_MAX_CHARS: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "32000",
    example: "32000",
    description: "Maximum characters per diff chunk submitted to the LLM scanner.",
  },
  DIFF_FILE_MAX_CHARS: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "50000",
    example: "50000",
    description: "Maximum diff characters per file before truncation.",
  },
  MOCK_LLM: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Enable deterministic mock LLM responses (forbidden with live `gsk_` keys).",
  },
  MOCK_LLM_LATENCY_MS: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "0",
    example: "0",
    description: "Simulated mock LLM latency in milliseconds (0-10000).",
  },
  SECUREFLOW_AI_PATCH_SUGGESTIONS: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description:
      "Opt-in flag enabling AI-generated PR patch suggestions when deterministic remediation lacks a replacement.",
  },
  SECUREFLOW_AI_PATCH_MAX_CALLS: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "3",
    example: "3",
    description:
      "Hard cap on AI patch suggestion provider calls per webhook run (0 disables, max 10).",
  },
  FINDING_AGE_TARGET_CRITICAL: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "3",
    example: "3",
    description: "SLA target age in days for CRITICAL findings.",
  },
  FINDING_AGE_TARGET_HIGH: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "14",
    example: "14",
    description: "SLA target age in days for HIGH findings.",
  },
  FINDING_AGE_TARGET_MEDIUM: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "30",
    example: "30",
    description: "SLA target age in days for MEDIUM findings.",
  },
  FINDING_AGE_TARGET_LOW: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    defaultValue: "90",
    example: "90",
    description: "SLA target age in days for LOW findings.",
  },
  FINDING_AGE_TARGET_INFO: {
    group: "AI & Scanning",
    required: false,
    secret: false,
    example: "",
    description: "Optional SLA target age in days for INFO findings.",
  },

  REDIS_URL: {
    group: "Redis & Caching",
    required: false,
    secret: true,
    example: "",
    description: "Redis connection URI (`redis://` or `rediss://`) for queues, locks, and caching.",
  },
  UPSTASH_REDIS_REST_URL: {
    group: "Redis & Caching",
    required: false,
    secret: false,
    example: "",
    description: "Optional Upstash Redis REST endpoint URL.",
  },
  UPSTASH_REDIS_REST_TOKEN: {
    group: "Redis & Caching",
    required: false,
    secret: true,
    example: "",
    description: "Upstash Redis REST authentication token.",
  },
  SCAN_CACHE_TTL_SECONDS: {
    group: "Redis & Caching",
    required: false,
    secret: false,
    defaultValue: "86400",
    example: "86400",
    description: "TTL in seconds for cached PR scan results.",
  },
  LLM_CACHE_TTL_SECONDS: {
    group: "Redis & Caching",
    required: false,
    secret: false,
    defaultValue: "86400",
    example: "86400",
    description: "TTL in seconds for cached LLM security explanations.",
  },
  AUDIO_CACHE_TTL_SECONDS: {
    group: "Redis & Caching",
    required: false,
    secret: false,
    defaultValue: "86400",
    example: "86400",
    description: "TTL in seconds for cached ElevenLabs audio debriefs.",
  },

  OUTBOUND_WEBHOOK_TIMEOUT_MS: {
    group: "Outbound Webhooks & Voice",
    required: false,
    secret: false,
    defaultValue: "10000",
    example: "10000",
    description: "HTTP timeout in milliseconds for outbound webhook deliveries.",
  },
  OUTBOUND_WEBHOOK_MAX_RESPONSE_BYTES: {
    group: "Outbound Webhooks & Voice",
    required: false,
    secret: false,
    defaultValue: "65536",
    example: "65536",
    description: "Maximum response bytes read from outbound webhook targets.",
  },
  OUTBOUND_WEBHOOK_ALLOWED_HOSTS: {
    group: "Outbound Webhooks & Voice",
    required: false,
    secret: false,
    example: "",
    description: "Comma-separated allowlist of outbound webhook hostnames.",
  },
  OUTBOUND_WEBHOOK_ALLOW_INSECURE_HTTP: {
    group: "Outbound Webhooks & Voice",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Permit plain HTTP outbound webhooks (non-production/explicit opt-in only).",
  },
  OUTBOUND_WEBHOOK_ALLOW_PRIVATE_NETWORKS: {
    group: "Outbound Webhooks & Voice",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Permit outbound webhooks to RFC1918/private network targets.",
  },
  ELEVENLABS_API_KEY: {
    group: "Outbound Webhooks & Voice",
    required: false,
    secret: true,
    example: "",
    description: "ElevenLabs API key for voice alert and debrief generation.",
  },
  ELEVENLABS_VOICE_ID_DEFAULT: {
    group: "Outbound Webhooks & Voice",
    required: false,
    secret: false,
    example: "",
    description: "Default ElevenLabs voice ID.",
  },
  ELEVENLABS_VOICE_ID_ALERT: {
    group: "Outbound Webhooks & Voice",
    required: false,
    secret: false,
    example: "",
    description: "ElevenLabs voice ID used for security alerts.",
  },
  ELEVENLABS_VOICE_ID_HEIST: {
    group: "Outbound Webhooks & Voice",
    required: false,
    secret: false,
    example: "",
    description: "ElevenLabs voice ID used for heist narration.",
  },
  ELEVENLABS_MODEL_ID: {
    group: "Outbound Webhooks & Voice",
    required: false,
    secret: false,
    defaultValue: "eleven_turbo_v2_5",
    example: "eleven_turbo_v2_5",
    description: "ElevenLabs synthesis model ID.",
  },

  BREVO_API_KEY: {
    group: "Notifications & Digest",
    required: false,
    secret: true,
    example: "",
    description: "Brevo transactional email API key for weekly security digests.",
  },
  BREVO_SENDER_EMAIL: {
    group: "Notifications & Digest",
    required: false,
    secret: false,
    example: "security@secureflow.dev",
    description: "Verified Brevo sender email address.",
  },
  BREVO_SENDER_NAME: {
    group: "Notifications & Digest",
    required: false,
    secret: false,
    example: "SecureFlow Security",
    description: "Display name for Brevo digest emails.",
  },
  WEEKLY_DIGEST_SCHEDULE: {
    group: "Notifications & Digest",
    required: false,
    secret: false,
    example: "0 9 * * 1",
    description: "Cron expression controlling scheduled weekly security digest dispatches.",
  },
  SMTP_HOST: {
    group: "Notifications & Digest",
    required: false,
    secret: false,
    example: "",
    description: "SMTP relay hostname used when Brevo is not configured.",
  },
  SMTP_PORT: {
    group: "Notifications & Digest",
    required: false,
    secret: false,
    defaultValue: "587",
    example: "587",
    description: "SMTP relay TCP port.",
  },
  SMTP_USER: {
    group: "Notifications & Digest",
    required: false,
    secret: false,
    example: "",
    description: "SMTP authentication username.",
  },
  SMTP_PASS: {
    group: "Notifications & Digest",
    required: false,
    secret: true,
    example: "",
    description: "SMTP authentication password.",
  },
  SMTP_FROM: {
    group: "Notifications & Digest",
    required: false,
    secret: false,
    example: "SecureFlow Security <security@secureflow.dev>",
    description: "From header used on SMTP emails.",
  },
  SMTP_SECURE: {
    group: "Notifications & Digest",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description: "Use TLS immediately on SMTP connect (typically port 465).",
  },

  NODE_ENV: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    example: "production",
    description: "Node runtime mode (`development`, `test`, or `production`).",
    omitFromExample: true,
  },
  LOG_LEVEL: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    defaultValue: "info (debug in dev, error in test)",
    example: "info",
    description: "Structured logger level (`debug`, `info`, `warn`, `error`, `silent`).",
  },
  FINDING_SNIPPET_REDACT_DAYS: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    defaultValue: "90",
    example: "90",
    description: "Days before stored finding snippets are scrubbed by retention cleanup.",
  },
  WEBHOOK_EVENT_RETENTION_DAYS: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    defaultValue: "30",
    example: "30",
    description: "Retention period in days for webhook delivery logs.",
  },
  SCAN_RESULT_RETENTION_DAYS: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    defaultValue: "180",
    example: "180",
    description: "Retention period in days for archived scan records.",
  },
  AUDIT_LOG_RETENTION_DAYS: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    defaultValue: "365",
    example: "365",
    description: "Retention period in days for immutable audit logs.",
  },
  DATA_RETENTION_DAYS: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    example: "",
    description: "Optional global fallback retention override in days.",
  },
  SHUTDOWN_GRACE_PERIOD_MS: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    defaultValue: "25000",
    example: "25000",
    description: "Shared graceful shutdown drain period in milliseconds.",
  },
  SERVER_SHUTDOWN_TIMEOUT_MS: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    defaultValue: "25000",
    example: "25000",
    description: "HTTP server graceful shutdown timeout override in milliseconds.",
  },
  WORKER_SHUTDOWN_TIMEOUT_MS: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    defaultValue: "25000",
    example: "25000",
    description: "Queue worker graceful shutdown timeout override in milliseconds.",
  },
  OVSX_PAT: {
    group: "Operations & Retention",
    required: false,
    secret: true,
    example: "",
    description: "Open VSX Registry personal access token used to publish the VS Code extension.",
  },
  PRIVATE_KEY_PASSWORD: {
    group: "Operations & Retention",
    required: false,
    secret: true,
    example: "",
    description: "Passphrase for the private key used to sign the JetBrains IDE plugin archive.",
  },
  JETBRAINS_MARKETPLACE_TOKEN: {
    group: "Operations & Retention",
    required: false,
    secret: true,
    example: "",
    description:
      "JetBrains Marketplace personal access token used to publish the JetBrains IDE plugin.",
  },

  DATABASE_URL_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/database_url",
    description: "Path to a file containing `DATABASE_URL`.",
    omitFromExample: true,
  },
  DATABASE_POOL_URL_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/database_pool_url",
    description: "Path to a file containing `DATABASE_POOL_URL`.",
    omitFromExample: true,
  },
  GROQ_API_KEY_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/groq_api_key",
    description: "Path to a file containing `GROQ_API_KEY`.",
    omitFromExample: true,
  },
  GITHUB_WEBHOOK_SECRET_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/github_webhook_secret",
    description: "Path to a file containing `GITHUB_WEBHOOK_SECRET`.",
    omitFromExample: true,
  },
  GITHUB_PRIVATE_KEY_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/github_private_key",
    description: "Path to a file containing `GITHUB_PRIVATE_KEY`.",
    omitFromExample: true,
  },
  GITHUB_CLIENT_SECRET_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/github_client_secret",
    description: "Path to a file containing `GITHUB_CLIENT_SECRET`.",
    omitFromExample: true,
  },
  AUTH_SECRET_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/auth_secret",
    description: "Path to a file containing `AUTH_SECRET`.",
    omitFromExample: true,
  },
  ARMORIQ_API_KEY_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/armoriq_api_key",
    description: "Path to a file containing `ARMORIQ_API_KEY`.",
    omitFromExample: true,
  },
  ARMORIQ_PROOF_SIGNING_KEY_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/armoriq_proof_signing_key",
    description: "Path to a file containing `ARMORIQ_PROOF_SIGNING_KEY`.",
    omitFromExample: true,
  },
  UPSTASH_REDIS_REST_TOKEN_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/upstash_redis_rest_token",
    description: "Path to a file containing `UPSTASH_REDIS_REST_TOKEN`.",
    omitFromExample: true,
  },
  ELEVENLABS_API_KEY_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/elevenlabs_api_key",
    description: "Path to a file containing `ELEVENLABS_API_KEY`.",
    omitFromExample: true,
  },
  BREVO_API_KEY_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/brevo_api_key",
    description: "Path to a file containing `BREVO_API_KEY`.",
    omitFromExample: true,
  },
  SMTP_PASS_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/smtp_pass",
    description: "Path to a file containing `SMTP_PASS`.",
    omitFromExample: true,
  },
  REDIS_URL_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/redis_url",
    description: "Path to a file containing `REDIS_URL`.",
    omitFromExample: true,
  },
  ENCRYPTION_KEY_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/encryption_key",
    description: "Path to a file containing `ENCRYPTION_KEY`.",
    omitFromExample: true,
  },
  ENCRYPTION_KEYS_FILE: {
    group: "Secret Files (_FILE)",
    required: false,
    secret: true,
    example: "/run/secrets/encryption_keys",
    description: "Path to a file containing `ENCRYPTION_KEYS`.",
    omitFromExample: true,
  },
  OTEL_EXPORTER_OTLP_ENDPOINT: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    example: "http://localhost:4318/v1/traces",
    description:
      "Optional OpenTelemetry OTLP HTTP trace collector endpoint. When unset or empty, tracing stays disabled with zero overhead.",
  },
  OTEL_SERVICE_NAME: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    defaultValue: "secureflow",
    example: "secureflow",
    description: "Service name reported on OpenTelemetry trace resources.",
  },
  OTEL_SDK_DISABLED: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    defaultValue: "false",
    example: "false",
    description:
      "Set to `true` to force-disable OpenTelemetry tracing even if an endpoint is configured.",
    omitFromExample: true,
  },
  OTEL_TRACING_ENABLED: {
    group: "Operations & Retention",
    required: false,
    secret: false,
    defaultValue: "true",
    example: "true",
    description:
      "Set to `false` to disable SecureFlow OpenTelemetry SDK initialization even if an endpoint is configured.",
    omitFromExample: true,
  },
};

export function parseEnvExampleKeys(content: string): string[] {
  const keys: string[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const match = line.match(/^([A-Z][A-Z0-9_]*)=/);
    if (match) {
      keys.push(match[1]);
    }
  }
  return keys;
}

export function checkEnvExampleMatchesSchema(envExampleContent: string): {
  missingInExample: string[];
  unknownInExample: string[];
} {
  const exampleKeys = parseEnvExampleKeys(envExampleContent);
  const exampleSet = new Set(exampleKeys);
  const schemaSet = new Set<string>(ENV_SCHEMA_KEYS as readonly string[]);

  const unknownInExample = exampleKeys.filter((k) => !schemaSet.has(k));
  const missingInExample = (ENV_SCHEMA_KEYS as readonly string[]).filter(
    (key) => !ENV_VAR_DOCS[key as keyof Env].omitFromExample && !exampleSet.has(key),
  );

  return { missingInExample, unknownInExample };
}

export function generateEnvDocsMarkdown(): string {
  const lines: string[] = [
    "<!-- GENERATED FROM src/lib/env.ts + src/lib/env-docs.ts — DO NOT EDIT MANUALLY. Run `npm run env:docs` to regenerate. -->",
    "",
    "# Environment Variables Reference",
    "",
    "SecureFlow validates all environment variables at boot using [`src/lib/env.ts`](../src/lib/env.ts) (`validateEnv()`). Missing required variables and malformed values are grouped and fail startup immediately without printing secret values.",
    "",
    "- **Regenerate this document**: `npm run env:docs`",
    "- **Check `.env.example` and docs against schema**: `npm run env:check`",
    "- **Secret files**: Any supported secret variable accepts a `<NAME>_FILE` companion path for Kubernetes/Docker secrets.",
    "",
  ];

  for (const group of GROUP_ORDER) {
    const keys = (ENV_SCHEMA_KEYS as readonly (keyof Env)[]).filter(
      (key) => ENV_VAR_DOCS[key].group === group,
    );
    if (keys.length === 0) continue;

    lines.push(`## ${group}`, "");
    lines.push("| Variable | Required | Secret | Default | Description |");
    lines.push("| --- | --- | --- | --- | --- |");

    for (const key of keys) {
      const meta = ENV_VAR_DOCS[key];
      const reqLabel = meta.required ? "Yes" : "No";
      const secretLabel = meta.secret || isSecretEnvVar(key) ? "Yes" : "No";
      const defaultCell = meta.defaultValue ? `\`${meta.defaultValue}\`` : "—";
      const desc = meta.description.replace(/\|/g, "\\|");
      lines.push(`| \`${key}\` | ${reqLabel} | ${secretLabel} | ${defaultCell} | ${desc} |`);
    }

    lines.push("");
  }

  return `${lines.join("\n").trimEnd()}\n`;
}
