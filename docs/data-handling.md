# Data Handling & Privacy

SecureFlow inspects pull request code diffs to detect vulnerabilities, hardcoded secrets, and policy violations. This document explains **what code and metadata leave your repository, what is masked first, what SecureFlow stores, how long each item is kept, how to delete it, and how to self-host with zero external code egress**.

Every item below reflects the current codebase and configuration options. For retention CLI mechanics and batch execution details, also see [Data Retention](./data-retention.md).

---

## Data Flow Overview

When a pull request is opened or updated on GitHub (or GitLab / Bitbucket via inbound webhooks):

1. **Webhook Ingestion**: [src/app/api/webhooks/github/route.ts](../src/app/api/webhooks/github/route.ts) validates the webhook signature, records delivery metadata, deduplicates replays, and places a job in Redis (BullMQ).
2. **File & PR Filtering**: The scan worker ([src/lib/queue/worker.ts](../src/lib/queue/worker.ts) and [src/lib/scanner/scanEngine.ts](../src/lib/scanner/scanEngine.ts)) checks `skipDrafts` / `skipAuthors` in base-branch `.secureflow.json`, then fetches only the pull request's changed files from GitHub.
3. **Default & Custom Ignores**: Files matching built-in `DEFAULT_IGNORE_PATTERNS` ([src/lib/armor/ignore-rules.ts](../src/lib/armor/ignore-rules.ts)) or repository base-branch `.secureflowignore` rules are excluded from LLM prompts (while still undergoing deterministic local secret pre-screening).
4. **Local Masking Before LLM Egress**: [src/lib/armor/scanner.ts](../src/lib/armor/scanner.ts) extracts changed diff hunks (plus configurable `contextLines`, default `5`), strips control characters, and runs `maskIngressFileContent()` ([src/lib/armor/secret-masking.ts](../src/lib/armor/secret-masking.ts)) before constructing LLM prompts.
5. **LLM Analysis & Verification**: Masked diff chunks are sent to the configured AI provider (`groq` by default, or local `ollama` / `vllm` / private endpoint via `AI_PROVIDER`). Outbound cloud requests attach Enterprise Zero-Data-Retention headers ([src/lib/armor/zero-retention-config.ts](../src/lib/armor/zero-retention-config.ts)).
6. **Masking Before Persistence & Output**: Finding descriptions, code snippets, AI explanations, and remediations pass through `maskFindingText()` / `maskSecrets()` before being persisted to PostgreSQL (`Finding`, optionally encrypted at rest with AES-256-GCM) or posted back as GitHub check-run annotations and PR comments.

---

## Complete Data Flow Inventory

| Data Item                                        | Purpose                                                                                                                                                                                             | Storage / Processing Location                                                                              | Masking & Protection                                                                                                                                                                                                                    | Retention                                                                                                                                                                 | Deletion / Erasure Path                                                                                                                                                                    |
| ------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Inbound Webhook Payloads**                     | Verify webhook authenticity, deduplicate deliveries, and pass PR identifiers to scan workers                                                                                                        | **Redis / BullMQ** (`github-webhooks`, `scanQueue`, `sbomQueue`, `github-webhooks-dlq`)                    | Signature verified before enqueue; `WebhookJobData` holds delivery payload in Redis while queued                                                                                                                                        | Completed jobs: **24 hours** (`86,400s`); Failed jobs: **48 hours** (`172,800s`); DLQ: until cleared                                                                      | Auto-expires in Redis (`removeOnComplete` / `removeOnFail`); DLQ entries purged via Admin Queue UI (`deleteDLQJob`, `clearAllDLQ`) or `DELETE /api/webhooks/dlq`                           |
| **Webhook Event & Delivery Diagnostics**         | Delivery idempotency (`WebhookEvent`) and troubleshooting outcome logs (`WebhookDelivery`)                                                                                                          | **PostgreSQL** (`WebhookEvent`, `webhook_deliveries`)                                                      | `WebhookDelivery` stores outcome/reason codes and sanitized error summaries (`<= 300` chars, tokens stripped via `sanitizeDeliveryError`); **never** stores raw payload bodies                                                          | `WebhookEvent`: **30 days** (`WEBHOOK_EVENT_RETENTION_DAYS`); `WebhookDelivery`: **7 days** (`WEBHOOK_DELIVERY_RETENTION_DAYS`)                                           | Purged automatically when running `npm run retention -- --apply` (override with `--only=webhookEvent` / `--only=webhookDelivery`)                                                          |
| **Code Diff Sent to LLM Provider**               | AI vulnerability detection, explanation generation (`explain-stream`), critical finding verification, and remediation suggestions (`remediate`)                                                     | **Configured LLM API** (default: Groq; optional: local Ollama, vLLM, or custom OpenAI-compatible endpoint) | Skips ignored/oversized files; limits to changed hunks + `contextLines` (default `5`); control chars stripped; secrets, private keys, internal IPs/URLs, and high-entropy tokens masked by `maskIngressFileContent()`; ZDR headers sent | **Zero retention requested** via ZDR HTTP headers for cloud APIs (governed by provider contract); **0 external retention** when self-hosting local inference or `--no-ai` | Transient inference request only; eliminate external transfer completely by routing `AI_PROVIDER` to local `ollama` / `vllm` or running CLI `--no-ai`                                      |
| **Scan Results & Findings**                      | Track PR pass/review/block verdicts, finding fingerprints, severity metrics, trends, and remediation workflows                                                                                      | **PostgreSQL** (`ScanResult`, `Finding`, `RemediationPatch`, `FindingNote`, `FindingTriage`)               | Masked with `maskFindingText()` before DB write; optional AES-256-GCM encryption at rest (`ENCRYPTION_ENABLED=true`) for `Finding.codeSnippet` and `Finding.explanation`                                                                | `ScanResult` + cascaded `Finding`: **180 days** (`SCAN_RESULT_RETENTION_DAYS`); `OPEN` triage decisions exempt snippets until resolved/dismissed                          | Single finding: `DELETE /api/findings/[id]`; Batch purge: `npm run retention -- --apply`; Full repo/user wipe: delete `User` / `Repository` (`onDelete: Cascade`)                          |
| **Stored Code Snippets (`Finding.codeSnippet`)** | Show exact matched lines in dashboard triage views and PR check-run annotations                                                                                                                     | **PostgreSQL** (`Finding.codeSnippet`)                                                                     | Passed through `maskSecrets()` on creation; encrypted at rest with `ENCRYPTION_KEY` when `ENCRYPTION_ENABLED=true`                                                                                                                      | **Redacted after 90 days** (`FINDING_SNIPPET_REDACT_DAYS`, default `90`, min `1`), replaced with `[REDACTED — retention policy]` while non-OPEN findings keep metadata    | Accelerated redaction via `npm run retention -- --only=findingSnippet --days=1 --apply`; immediate deletion via `DELETE /api/findings/[id]` or `ScanResult` cascade                        |
| **Policy Backtest Inputs & Scan Caches**         | Allow policy changes to preview historical impact without re-fetching diffs (`StoredScanInput`); deduplicate repeated force-pushes (`ScanCache`); cache optional voice alerts (`AudioDebriefCache`) | **PostgreSQL** (`stored_scan_inputs`, `scan_cache`, `audio_debrief_cache`) & Redis cache                   | Cached findings contain already-masked snippets; `AudioDebriefCache` is only populated when opt-in Voice Alerts are enabled                                                                                                             | `ScanCache` / `AudioDebriefCache`: expire per entry `expiresAt` TTL; `StoredScanInput`: lives with parent `Repository`                                                    | `ScanCache` auto-prunes expired keys and can be cleared per key pattern (`invalidateScanCache`); `StoredScanInput` cascades when `Repository` is deleted                                   |
| **Audit Logs & Enforcement Ledgers**             | Tamper-evident record of triage changes, policy edits, role updates, user deletions, DLQ actions, retention runs, and ArmorIQ decisions                                                             | **PostgreSQL** (`AuditLog`, `AuditEventLedger`, `ArmorIQEnforcementLog`)                                   | SHA-256 hash chaining (`previousHash`, `entryHash`); **never** stores raw source code snippets or prompts (`ArmorIQEnforcementLog.privacyLevel` defaults to `"REDACTED"`)                                                               | `AuditLog`: **365 days** (`AUDIT_LOG_RETENTION_DAYS`)                                                                                                                     | Deleted on schedule via `npm run retention -- --only=auditLog --apply`; on GDPR user erasure, anonymize via `UPDATE "AuditLog" SET "userId" = NULL WHERE "userId" = '<id>'` or delete rows |
| **GitHub PR Comments & Check Runs**              | Report scan verdict, inline annotations, and optional suggested fixes back to PR authors                                                                                                            | **GitHub Checks & Pull Request API**                                                                       | All descriptions, snippets, and remediation suggestions are scrubbed via `maskFindingText()` / `maskSecrets()` before posting; Slack/Teams/Weekly Digest exclude raw snippets                                                           | Controlled by GitHub repository retention                                                                                                                                 | Delete or edit comments in GitHub UI / API; revoke GitHub App installation access at any time                                                                                              |
| **API Tokens, Outbound Webhooks & App Logs**     | CLI/API auth (`ApiToken`), SIEM/chat notifications (`OutboundWebhook`), operational debugging (`logger.ts`)                                                                                         | **PostgreSQL** (`ApiToken`, `OutboundWebhook`, `SecurityDigest`), stdout logs                              | `ApiToken` stores SHA-256 hash only; chat/outbound secrets encrypted at rest with AES-256-GCM; logs scrubbed by `scrubCredentials()`                                                                                                    | User-managed (`ApiToken` expiresAt/revokedAt; `OutboundWebhook` delivery logs); stdout governed by host log driver                                                        | Revoke tokens / delete webhooks in **Dashboard → Settings**; uninstall removes integration credentials                                                                                     |

---

## Secret Masking Before LLM Calls and Storage

Before any changed code reaches an LLM prompt or is written to PostgreSQL or GitHub comments, SecureFlow applies layered deterministic redaction ([src/lib/armor/secret-masking.ts](../src/lib/armor/secret-masking.ts)):

1. **Known Provider & Credential Rules (`maskKnownSecretFormats`)**: Redacts API tokens and keys (Anthropic, OpenAI, GitHub, GitLab, AWS, Slack, Stripe, npm, Hugging Face, Vault, Google Cloud, etc.), PEM private keys, `Authorization` / Bearer / Basic headers, database connection string passwords, internal RFC 1918 IP addresses (`[REDACTED_BY_THE_PROFESSOR:IP_ADDR]`), `.internal`/`.local`/`.corp`/`.lan` hostnames (`[REDACTED_BY_THE_PROFESSOR:INTERNAL_URL]`), and secret-named assignments while leaving explicit non-secret placeholders (`process.env.*`, `mock_*`, `changeme`) intact so signal is preserved.
2. **Shannon Entropy Pass (`maskHighEntropyTokens`)**: Evaluates remaining opaque literals (`looksLikeCredential()`) and replaces suspected high-entropy secrets with `[REDACTED_BY_THE_PROFESSOR]`, excluding benign UUIDs, CSS tokens, and natural-language identifiers.
3. **Zero-Data-Retention Outbound Headers**: When calling external LLM endpoints, `getEnterprisePrivacyHeaders()` ([src/lib/armor/zero-retention-config.ts](../src/lib/armor/zero-retention-config.ts)) sets:
   - `X-Enterprise-Zero-Retention: true`
   - `X-Data-Opt-Out: 1`
   - `X-No-Model-Training: true`
4. **Error & Log Redaction**: Operational error responses and logs run through `scrubCredentials()` / `scrubSensitiveData()` ([src/lib/redaction.ts](../src/lib/redaction.ts)) to strip connection strings, bearer tokens, private keys, and configured environment secret values (`DEFAULT_SECRET_VARS`).

> [!IMPORTANT]
> Automated masking combines deterministic rules and entropy heuristics — novel or proprietary variable names without recognizable key structure or high entropy may still appear in surrounding diff lines sent to a cloud LLM or saved in `Finding.codeSnippet`. For sensitive intellectual property, self-host with local inference and enable field encryption at rest.

---

## Retention Options and Deletion Paths

Retention enforcement is implemented in [src/lib/retention/policy.ts](../src/lib/retention/policy.ts) and [src/lib/retention/purge.ts](../src/lib/retention/purge.ts).

### Configurable Retention Windows

Each window is validated at load time (`1`–`3650` days, whole numbers):

| Environment Variable              | Target                      | Default    | Action Taken After Window                                                                                                                                                           |
| --------------------------------- | --------------------------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `FINDING_SNIPPET_REDACT_DAYS`     | `findingSnippet`            | `90` days  | Replaces `Finding.codeSnippet` with `[REDACTED — retention policy]` while preserving finding metadata for resolved/dismissed findings (`OPEN` findings remain intact until triaged) |
| `WEBHOOK_DELIVERY_RETENTION_DAYS` | `webhookDelivery`           | `7` days   | Deletes `webhook_deliveries` rows                                                                                                                                                   |
| `WEBHOOK_EVENT_RETENTION_DAYS`    | `webhookEvent`              | `30` days  | Deletes `WebhookEvent` replay-idempotency rows                                                                                                                                      |
| `SCAN_RESULT_RETENTION_DAYS`      | `scanResult`                | `180` days | Deletes `ScanResult` rows (cascades to `Finding`, `RemediationPatch`, and `FindingNote`)                                                                                            |
| `AUDIT_LOG_RETENTION_DAYS`        | `auditLog`                  | `365` days | Deletes `AuditLog` entries                                                                                                                                                          |
| `DATA_RETENTION_DAYS`             | Global self-hosted fallback | Unset      | Optional convenience override applied across retention targets when set                                                                                                             |

Preview changes safely with a dry run before deleting anything:

```bash
npm run retention                      # dry run — prints affected counts, modifies nothing
npm run retention -- --apply           # applies configured retention windows in batches of 500
npm run retention -- --only=findingSnippet --days=1 --apply
```

### User, Repository, and Ad-Hoc Deletion Paths

- **Self-Service Data Export (`Settings → Privacy → Download my data`)**: Call `GET /api/privacy/export` or use **Dashboard → Settings → Privacy** to download a strictly user-scoped JSON archive containing your account profile, connected repositories, pull request metadata, masked findings, policy toggles/versions, and audit log entries. Secrets, OAuth tokens, API token hashes, and webhook secrets are excluded.
- **Self-Service Account Deletion (`Settings → Privacy → Delete my account`)**: Call `DELETE /api/privacy/account` (after typing your exact account name to confirm) or use **Dashboard → Settings → Privacy**. In a single idempotent database transaction, SecureFlow removes your `User`, `Account`, `Session`, `ApiToken`, `OutboundWebhook`, `SavedView`, `Notification`, `SecurityDigest`, `FindingNote`, `UserPolicyToggle`, `PolicyVersion`, `UserRole`, `Repository` (cascading `PullRequest`, `ScanResult`, `Finding`, `RemediationPatch`, `StoredScanInput`, and `ScanJob`), and repository-scoped `WebhookEvent` / `WebhookDelivery` records; anonymizes non-cascade `FindingTriage`, `SuppressionRule`, `InstallationSettings`, and `AuditLog` (`userId = NULL`) references; revokes OAuth/session credentials; disconnects personal GitHub App installations; invalidates existing JWT sessions immediately; and records a minimal non-PII `ACCOUNT_SELF_DELETE` audit entry using a SHA-256 surrogate user hash.
- **Single Finding Deletion**: Call `DELETE /api/findings/[id]` (requires repository ownership and `findings:delete` RBAC permission; writes a `finding.delete` `AuditLog` entry).
- **DLQ Payload Removal**: Purge individual or all failed webhook payloads from Admin Queue (`/admin/queue`) or `DELETE /api/webhooks/dlq`.
- **Admin User / Tenant Erasure**: Deleting a `User` row (via Admin user management `deleteUser()` or SQL `DELETE FROM "User" WHERE id = '<user-id>'`) cascades to owned `Repository`, `PullRequest`, `ScanResult`, `Finding`, `StoredScanInput`, `FindingTriage`, `FindingNote`, `Notification`, `ApiToken`, `OutboundWebhook`, `SavedView`, `Account`, and `Session` records.
- **Audit Log Anonymization**: Because `AuditLog.userId` uses `onDelete: SetNull`, `deleteMyAccount()` sets `AuditLog.userId = NULL` automatically in the deletion transaction (for manual SQL erasure, run `UPDATE "AuditLog" SET "userId" = NULL WHERE "userId" = '<user-id>'` as documented in [Data Retention](./data-retention.md#handling-an-erasure-request)).

---

## Self-Hosting to Keep All Code & Data Local

You can deploy SecureFlow inside your own VPC or air-gapped network so repository diffs never leave infrastructure you control:

1. **Self-Host App, Database, and Queue**: Deploy the Next.js app, PostgreSQL database, Redis, and BullMQ worker via Docker Compose (`docker-compose.yml`) or Helm/Kubernetes ([docs/deployment.md](./deployment.md)).
2. **Route AI Inference Locally (Zero Cloud Egress)**: Point `AI_PROVIDER` to a private OpenAI-compatible runtime such as Ollama or vLLM ([docs/local-inference.md](./local-inference.md)):

   ```env
   AI_PROVIDER=ollama
   LOCAL_AI_URL=http://localhost:11434/v1
   LOCAL_AI_MODEL=llama3
   ```

   SecureFlow validates air-gapped endpoints (`isLocalEndpoint()` / `isAirGappedEndpoint()`) so inference stays on loopback (`localhost`, `127.0.0.1`) or RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).

3. **Use CLI Local / Heuristic-Only Modes**: Run `secureflow --local` against a local Ollama/vLLM server, or `secureflow --no-ai` to perform deterministic static, regex, entropy, license, and workflow checks with zero AI calls and no database persistence.
4. **Encrypt Stored Snippets & Explanations at Rest**: Enable AES-256-GCM field-level encryption ([docs/security/finding-encryption.md](./security/finding-encryption.md)) before storing `Finding.codeSnippet` and `Finding.explanation`:

   ```env
   ENCRYPTION_ENABLED=true
   ENCRYPTION_KEY=<64-char-hex-or-base64-key>
   ```

5. **Enforce Network Egress Controls**: Apply Kubernetes `NetworkPolicy` manifests ([docs/deployment.md](./deployment.md)) restricting worker outbound traffic exclusively to GitHub APIs (or GitHub Enterprise Server), your internal Postgres/Redis instances, and your local LLM endpoint.

---

## Settings That Minimize Data Sent or Stored

Use these configuration controls to minimize the volume of code inspected, transmitted, and retained:

| Goal                                          | Control / Setting                                                                | Effect                                                                                                                                   |
| --------------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| **Send zero code to cloud LLMs**              | `AI_PROVIDER=ollama` / `vllm`, or CLI `--local` / `--no-ai`                      | Keeps inference local on your network or disables LLM scanning entirely                                                                  |
| **Reduce diff context sent per file**         | `"contextLines": 0` in `.secureflow.json` (or `SCANNER_CONTEXT_LINES=0`)         | Sends only changed lines (`0`–`20` allowed, default `5`) rather than surrounding source lines                                            |
| **Skip generated, vendored, and asset files** | `"includeDefaults": true` in `.secureflow.json` (default `true`)                 | Excludes lockfiles, minified assets, maps, `dist/`, `build/`, `node_modules/`, protobufs, and generated OpenAPI clients from LLM prompts |
| **Exclude sensitive directories outright**    | `.secureflowignore` on base branch                                               | Prevents matching paths (`secrets/**`, fixtures, proprietary dirs) from being read by the scanner                                        |
| **Narrow which files are analyzed**           | `policyScopes` in `.secureflow.json`                                             | Restricts policies to matching directory globs ([gate-configuration.md](./gate-configuration.md))                                        |
| **Avoid scanning draft & bot PRs**            | `"skipDrafts": true`, `"skipAuthors": ["dependabot[bot]", ...]`                  | Skips PR diff fetching and LLM analysis completely for drafts and listed bots                                                            |
| **Minimize code snippet retention time**      | Lower `FINDING_SNIPPET_REDACT_DAYS=1` + scheduled `npm run retention -- --apply` | Automatically replaces `Finding.codeSnippet` with `[REDACTED — retention policy]` as soon as `1` day after resolution/dismissal          |
| **Encrypt snippets at rest**                  | `ENCRYPTION_ENABLED=true` + `ENCRYPTION_KEY`                                     | Encrypts `Finding.codeSnippet` and `Finding.explanation` using AES-256-GCM before Postgres persistence                                   |
| **Avoid third-party voice TTS calls**         | Keep **Voice Alerts** disabled in Dashboard → Settings (off by default)          | Prevents finding titles/descriptions from being sent to ElevenLabs TTS and cached in `AudioDebriefCache`                                 |

> [!NOTE]
> Server-side pull request scans currently do not expose a boolean toggle to omit `Finding.codeSnippet` entirely during database persistence (`ScanResult` writes require masked snippets for dashboard review and fingerprint calculation). To prevent snippet exposure on disk, combine `ENCRYPTION_ENABLED=true` with a short `FINDING_SNIPPET_REDACT_DAYS` schedule, delete findings via `DELETE /api/findings/[id]`, or run `secureflow --no-ai` in CI without persisting to the dashboard database.

---

## Related Documentation

- [Data Retention Policy](./data-retention.md) — purge CLI reference, batching behavior, and user erasure SQL
- [Local Model & VRAM Configuration](./local-inference.md) — Ollama, vLLM, and air-gapped CLI/server setup
- [Threat Model & STRIDE Analysis](./threat-model.md) — trust boundaries, masking defenses, and residual risks
- [Finding Encryption at Rest](./security/finding-encryption.md) — AES-256-GCM configuration and key rotation
- [Deployment & Egress Hardening](./deployment.md) — Docker Compose, Helm, and Kubernetes `NetworkPolicy` isolation
- [Configurable PR Gate (`.secureflow.json`)](./gate-configuration.md) — `includeDefaults`, `contextLines`, `policyScopes`, `skipDrafts`, and `skipAuthors`
