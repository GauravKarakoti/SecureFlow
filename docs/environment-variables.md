<!-- GENERATED FROM src/lib/env.ts + src/lib/env-docs.ts — DO NOT EDIT MANUALLY. Run `npm run env:docs` to regenerate. -->

# Environment Variables Reference

SecureFlow validates all environment variables at boot using [`src/lib/env.ts`](../src/lib/env.ts) (`validateEnv()`). Missing required variables and malformed values are grouped and fail startup immediately without printing secret values.

- **Regenerate this document**: `npm run env:docs`
- **Check `.env.example` and docs against schema**: `npm run env:check`
- **Secret files**: Any supported secret variable accepts a `<NAME>_FILE` companion path for Kubernetes/Docker secrets.

## Database

| Variable            | Required | Secret | Default | Description                                                                        |
| ------------------- | -------- | ------ | ------- | ---------------------------------------------------------------------------------- |
| `DATABASE_URL`      | Yes      | Yes    | —       | Primary PostgreSQL connection URL used for Prisma migrations and direct DB access. |
| `DATABASE_POOL_URL` | Yes      | Yes    | —       | Pooled PostgreSQL connection URL preferred for runtime queries.                    |
| `DB_POOL_MAX`       | No       | No     | `10`    | Maximum connections per PostgreSQL pool instance.                                  |

## GitHub App & Webhooks

| Variable                                     | Required | Secret | Default                       | Description                                                                                                    |
| -------------------------------------------- | -------- | ------ | ----------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `GITHUB_APP_ID`                              | Yes      | No     | —                             | Numeric GitHub App identifier.                                                                                 |
| `GITHUB_WEBHOOK_SECRET`                      | Yes      | Yes    | —                             | Webhook HMAC-SHA256 shared secret (supports comma-separated rotation list).                                    |
| `GITHUB_PRIVATE_KEY`                         | Yes      | Yes    | —                             | PEM private key for the GitHub App (supports literal \n escapes).                                              |
| `GITHUB_CLIENT_ID`                           | Yes      | No     | —                             | GitHub OAuth App / GitHub App client ID.                                                                       |
| `GITHUB_CLIENT_SECRET`                       | Yes      | Yes    | —                             | GitHub OAuth App / GitHub App client secret.                                                                   |
| `GITHUB_API_URL`                             | No       | No     | `https://api.github.com`      | GitHub REST API base URL (HTTPS required in production).                                                       |
| `GITHUB_WEB_URL`                             | No       | No     | `https://github.com`          | GitHub web base URL for Enterprise Server links (HTTPS required in production).                                |
| `ALLOW_INSECURE_LOCAL_GITHUB_API`            | No       | No     | `false`                       | Permit plain HTTP loopback GitHub API URLs for local testing.                                                  |
| `GITHUB_WEBHOOK_MAX_BYTES`                   | No       | No     | `5242880`                     | Maximum accepted GitHub webhook payload size in bytes.                                                         |
| `WEBHOOK_MAX_BYTES`                          | No       | No     | `1048576`                     | Maximum accepted generic webhook payload size in bytes.                                                        |
| `WEBHOOK_ALLOW_UNBOUND_LEGACY_SIGNATURES`    | No       | No     | `false`                       | Allow legacy unbound webhook signature verification during migration.                                          |
| `GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED`        | No       | No     | `false`                       | Restrict GitHub webhook requests to GitHub meta hook IP ranges.                                                |
| `GITHUB_WEBHOOK_META_URL`                    | No       | No     | `https://api.github.com/meta` | Endpoint used to fetch GitHub webhook source CIDR ranges.                                                      |
| `GITHUB_WEBHOOK_IP_REFRESH_INTERVAL_SECONDS` | No       | No     | `3600`                        | Refresh interval (>= 60 seconds) for cached GitHub webhook IP allowlists.                                      |
| `WEBHOOK_REJECTION_ALERT_THRESHOLD`          | No       | No     | `10`                          | Number of rejected GitHub webhook signatures within the alert window that raises an alert (0 disables alerts). |
| `WEBHOOK_REJECTION_ALERT_WINDOW_SECONDS`     | No       | No     | `300`                         | Sliding window in seconds used to count rejected GitHub webhook signatures for alerting.                       |
| `WEBHOOK_SECURITY_EVENT_MAX_PER_MINUTE`      | No       | No     | `60`                          | Maximum webhook security events persisted to Postgres per minute to prevent database flooding.                 |
| `GITHUB_APP_URL`                             | No       | No     | —                             | Public installation URL for the GitHub App.                                                                    |

## Authentication & Security

| Variable                       | Required | Secret | Default | Description                                                                        |
| ------------------------------ | -------- | ------ | ------- | ---------------------------------------------------------------------------------- |
| `AUTH_SECRET`                  | Yes      | Yes    | —       | NextAuth / Auth.js session signing and encryption secret.                          |
| `AUTH_URL`                     | Yes      | No     | —       | Canonical base URL for authentication callbacks.                                   |
| `NEXT_PUBLIC_APP_URL`          | Yes      | No     | —       | Public application origin URL exposed to frontend pages and links.                 |
| `ARMORIQ_API_KEY`              | No       | Yes    | —       | ArmorIQ policy/verification API key.                                               |
| `ARMORIQ_PROOF_SIGNING_KEY`    | No       | Yes    | —       | Signing secret for ArmorIQ remediation authorization proofs.                       |
| `USER_ID`                      | No       | No     | —       | Optional ArmorIQ operator user identifier.                                         |
| `AGENT_ID`                     | No       | No     | —       | Optional ArmorIQ agent identifier.                                                 |
| `CSP_REPORT_ONLY`              | No       | No     | `false` | Serve Content-Security-Policy in report-only mode when true.                       |
| `CSP_REPORT_URI`               | No       | No     | —       | Optional endpoint URL to receive Content-Security-Policy violation reports.        |
| `TRUSTED_PROXY_HOP_COUNT`      | No       | No     | `0`     | Number of trusted reverse proxies (0-100) for extracting client IP.                |
| `TRUSTED_PROXY_IPS`            | No       | No     | —       | Comma-separated trusted proxy IP addresses or IPv4 CIDRs.                          |
| `NEXT_PUBLIC_MOCK_AUTH`        | No       | No     | `false` | Enable mock authentication UI in local/dev test environments only.                 |
| `ALLOW_MOCK_AUTH`              | No       | No     | `false` | Server flag permitting mock authentication providers outside production.           |
| `SESSION_IDLE_TIMEOUT_SECONDS` | No       | No     | `1800`  | Idle session timeout in seconds (>= 10).                                           |
| `SESSION_IDLE_WARNING_SECONDS` | No       | No     | `60`    | Seconds before idle expiration to warn the user (>= 1).                            |
| `ENCRYPTION_ENABLED`           | No       | Yes    | `false` | Enable AES-256-GCM finding snippet encryption at rest.                             |
| `FINDINGS_ENCRYPTION_ENABLED`  | No       | Yes    | —       | Legacy alias for ENCRYPTION_ENABLED.                                               |
| `ENCRYPTION_KEY`               | No       | Yes    | —       | 64-hex-character encryption key (required when ENCRYPTION_ENABLED=true).           |
| `ENCRYPTION_KEY_ID`            | No       | Yes    | —       | Key identifier used to tag encrypted finding records during key rotation.          |
| `ENCRYPTION_KEYS`              | No       | Yes    | —       | Comma-separated or JSON map of keyId:hexKey pairs for decrypting rotated findings. |

## AI & Scanning

| Variable                      | Required | Secret | Default              | Description                                                                |
| ----------------------------- | -------- | ------ | -------------------- | -------------------------------------------------------------------------- |
| `GROQ_API_KEY`                | Yes      | Yes    | —                    | Groq API key used by the security scanner and explanation flows.           |
| `AI_PROVIDER`                 | No       | No     | `groq`               | AI provider (`groq`, `ollama`, `vllm`, `openai`, or `custom`).             |
| `AI_MODEL`                    | No       | No     | `openai/gpt-oss-20b` | Primary AI model identifier.                                               |
| `AI_MODEL_NAME`               | No       | No     | —                    | Legacy alias for AI_MODEL.                                                 |
| `AI_BASE_URL`                 | No       | No     | —                    | Optional OpenAI-compatible AI endpoint URL (HTTP/HTTPS).                   |
| `REMEDIATION_PROVIDER`        | No       | No     | —                    | Legacy alias for AI_PROVIDER.                                              |
| `REMEDIATION_MODEL`           | No       | No     | —                    | Legacy alias for AI_MODEL.                                                 |
| `REMEDIATION_BASE_URL`        | No       | No     | —                    | Legacy alias for AI_BASE_URL.                                              |
| `LOCAL_AI_URL`                | No       | No     | —                    | Local vLLM/Ollama OpenAI-compatible inference base URL.                    |
| `LOCAL_AI_MODEL`              | No       | No     | `llama3`             | Model name served by the local inference endpoint.                         |
| `LOCAL_AI_FALLBACK_MODELS`    | No       | No     | —                    | Comma-separated fallback local AI models.                                  |
| `DIFF_CHUNK_MAX_CHARS`        | No       | No     | `32000`              | Maximum characters per diff chunk submitted to the LLM scanner.            |
| `DIFF_FILE_MAX_CHARS`         | No       | No     | `50000`              | Maximum diff characters per file before truncation.                        |
| `MOCK_LLM`                    | No       | No     | `false`              | Enable deterministic mock LLM responses (forbidden with live `gsk_` keys). |
| `MOCK_LLM_LATENCY_MS`         | No       | No     | `0`                  | Simulated mock LLM latency in milliseconds (0-10000).                      |
| `FINDING_AGE_TARGET_CRITICAL` | No       | No     | `3`                  | SLA target age in days for CRITICAL findings.                              |
| `FINDING_AGE_TARGET_HIGH`     | No       | No     | `14`                 | SLA target age in days for HIGH findings.                                  |
| `FINDING_AGE_TARGET_MEDIUM`   | No       | No     | `30`                 | SLA target age in days for MEDIUM findings.                                |
| `FINDING_AGE_TARGET_LOW`      | No       | No     | `90`                 | SLA target age in days for LOW findings.                                   |
| `FINDING_AGE_TARGET_INFO`     | No       | No     | —                    | Optional SLA target age in days for INFO findings.                         |

## Redis & Caching

| Variable                   | Required | Secret | Default | Description                                                                      |
| -------------------------- | -------- | ------ | ------- | -------------------------------------------------------------------------------- |
| `REDIS_URL`                | No       | Yes    | —       | Redis connection URI (`redis://` or `rediss://`) for queues, locks, and caching. |
| `UPSTASH_REDIS_REST_URL`   | No       | No     | —       | Optional Upstash Redis REST endpoint URL.                                        |
| `UPSTASH_REDIS_REST_TOKEN` | No       | Yes    | —       | Upstash Redis REST authentication token.                                         |
| `AUDIO_CACHE_TTL_SECONDS`  | No       | No     | `86400` | TTL in seconds for cached ElevenLabs audio debriefs.                             |
| `SCAN_CACHE_TTL_SECONDS`   | No       | No     | `86400` | TTL in seconds for cached PR scan results.                                       |
| `LLM_CACHE_TTL_SECONDS`    | No       | No     | `86400` | TTL in seconds for cached LLM security explanations.                             |

## Outbound Webhooks & Voice

| Variable                                  | Required | Secret | Default             | Description                                                                |
| ----------------------------------------- | -------- | ------ | ------------------- | -------------------------------------------------------------------------- |
| `OUTBOUND_WEBHOOK_TIMEOUT_MS`             | No       | No     | `10000`             | HTTP timeout in milliseconds for outbound webhook deliveries.              |
| `OUTBOUND_WEBHOOK_MAX_RESPONSE_BYTES`     | No       | No     | `65536`             | Maximum response bytes read from outbound webhook targets.                 |
| `OUTBOUND_WEBHOOK_ALLOWED_HOSTS`          | No       | No     | —                   | Comma-separated allowlist of outbound webhook hostnames.                   |
| `OUTBOUND_WEBHOOK_ALLOW_INSECURE_HTTP`    | No       | No     | `false`             | Permit plain HTTP outbound webhooks (non-production/explicit opt-in only). |
| `OUTBOUND_WEBHOOK_ALLOW_PRIVATE_NETWORKS` | No       | No     | `false`             | Permit outbound webhooks to RFC1918/private network targets.               |
| `ELEVENLABS_API_KEY`                      | No       | Yes    | —                   | ElevenLabs API key for voice alert and debrief generation.                 |
| `ELEVENLABS_VOICE_ID_DEFAULT`             | No       | No     | —                   | Default ElevenLabs voice ID.                                               |
| `ELEVENLABS_VOICE_ID_ALERT`               | No       | No     | —                   | ElevenLabs voice ID used for security alerts.                              |
| `ELEVENLABS_VOICE_ID_HEIST`               | No       | No     | —                   | ElevenLabs voice ID used for heist narration.                              |
| `ELEVENLABS_MODEL_ID`                     | No       | No     | `eleven_turbo_v2_5` | ElevenLabs synthesis model ID.                                             |

## Notifications & Digest

| Variable                 | Required | Secret | Default | Description                                                              |
| ------------------------ | -------- | ------ | ------- | ------------------------------------------------------------------------ |
| `BREVO_API_KEY`          | No       | Yes    | —       | Brevo transactional email API key for weekly security digests.           |
| `BREVO_SENDER_EMAIL`     | No       | No     | —       | Verified Brevo sender email address.                                     |
| `BREVO_SENDER_NAME`      | No       | No     | —       | Display name for Brevo digest emails.                                    |
| `WEEKLY_DIGEST_SCHEDULE` | No       | No     | —       | Cron expression controlling scheduled weekly security digest dispatches. |
| `SMTP_HOST`              | No       | No     | —       | SMTP relay hostname used when Brevo is not configured.                   |
| `SMTP_PORT`              | No       | No     | `587`   | SMTP relay TCP port.                                                     |
| `SMTP_USER`              | No       | No     | —       | SMTP authentication username.                                            |
| `SMTP_PASS`              | No       | Yes    | —       | SMTP authentication password.                                            |
| `SMTP_FROM`              | No       | No     | —       | From header used on SMTP emails.                                         |
| `SMTP_SECURE`            | No       | No     | `false` | Use TLS immediately on SMTP connect (typically port 465).                |

## Operations & Retention

| Variable                       | Required | Secret | Default                              | Description                                                            |
| ------------------------------ | -------- | ------ | ------------------------------------ | ---------------------------------------------------------------------- |
| `NODE_ENV`                     | No       | No     | —                                    | Node runtime mode (`development`, `test`, or `production`).            |
| `FINDING_SNIPPET_REDACT_DAYS`  | No       | No     | `90`                                 | Days before stored finding snippets are scrubbed by retention cleanup. |
| `WEBHOOK_EVENT_RETENTION_DAYS` | No       | No     | `30`                                 | Retention period in days for webhook delivery logs.                    |
| `SCAN_RESULT_RETENTION_DAYS`   | No       | No     | `180`                                | Retention period in days for archived scan records.                    |
| `AUDIT_LOG_RETENTION_DAYS`     | No       | No     | `365`                                | Retention period in days for immutable audit logs.                     |
| `DATA_RETENTION_DAYS`          | No       | No     | —                                    | Optional global fallback retention override in days.                   |
| `LOG_LEVEL`                    | No       | No     | `info (debug in dev, error in test)` | Structured logger level (`debug`, `info`, `warn`, `error`, `silent`).  |
| `SHUTDOWN_GRACE_PERIOD_MS`     | No       | No     | `25000`                              | Shared graceful shutdown drain period in milliseconds.                 |
| `SERVER_SHUTDOWN_TIMEOUT_MS`   | No       | No     | `25000`                              | HTTP server graceful shutdown timeout override in milliseconds.        |
| `WORKER_SHUTDOWN_TIMEOUT_MS`   | No       | No     | `25000`                              | Queue worker graceful shutdown timeout override in milliseconds.       |

## Secret Files (_FILE)

| Variable                         | Required | Secret | Default | Description                                            |
| -------------------------------- | -------- | ------ | ------- | ------------------------------------------------------ |
| `DATABASE_URL_FILE`              | No       | Yes    | —       | Path to a file containing `DATABASE_URL`.              |
| `DATABASE_POOL_URL_FILE`         | No       | Yes    | —       | Path to a file containing `DATABASE_POOL_URL`.         |
| `GROQ_API_KEY_FILE`              | No       | Yes    | —       | Path to a file containing `GROQ_API_KEY`.              |
| `GITHUB_WEBHOOK_SECRET_FILE`     | No       | Yes    | —       | Path to a file containing `GITHUB_WEBHOOK_SECRET`.     |
| `GITHUB_PRIVATE_KEY_FILE`        | No       | Yes    | —       | Path to a file containing `GITHUB_PRIVATE_KEY`.        |
| `GITHUB_CLIENT_SECRET_FILE`      | No       | Yes    | —       | Path to a file containing `GITHUB_CLIENT_SECRET`.      |
| `AUTH_SECRET_FILE`               | No       | Yes    | —       | Path to a file containing `AUTH_SECRET`.               |
| `ARMORIQ_API_KEY_FILE`           | No       | Yes    | —       | Path to a file containing `ARMORIQ_API_KEY`.           |
| `ARMORIQ_PROOF_SIGNING_KEY_FILE` | No       | Yes    | —       | Path to a file containing `ARMORIQ_PROOF_SIGNING_KEY`. |
| `UPSTASH_REDIS_REST_TOKEN_FILE`  | No       | Yes    | —       | Path to a file containing `UPSTASH_REDIS_REST_TOKEN`.  |
| `ELEVENLABS_API_KEY_FILE`        | No       | Yes    | —       | Path to a file containing `ELEVENLABS_API_KEY`.        |
| `BREVO_API_KEY_FILE`             | No       | Yes    | —       | Path to a file containing `BREVO_API_KEY`.             |
| `SMTP_PASS_FILE`                 | No       | Yes    | —       | Path to a file containing `SMTP_PASS`.                 |
| `REDIS_URL_FILE`                 | No       | Yes    | —       | Path to a file containing `REDIS_URL`.                 |
| `ENCRYPTION_KEY_FILE`            | No       | Yes    | —       | Path to a file containing `ENCRYPTION_KEY`.            |
| `ENCRYPTION_KEYS_FILE`           | No       | Yes    | —       | Path to a file containing `ENCRYPTION_KEYS`.           |
