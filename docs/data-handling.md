# Data Handling & Privacy

SecureFlow inspects pull request code diffs to detect vulnerabilities, hardcoded secrets, and policy violations. This document explains **what code and metadata leave your repository, what is masked first, what SecureFlow stores, how long each item is kept, how to delete it, and how to self-host with zero external code egress**.

Every item below reflects the current codebase and configuration options. For threat analysis see the [Threat Model & STRIDE Analysis](./threat-model.md); for retention windows and purge CLI details see [Data Retention](./data-retention.md) and **Dashboard → Settings**; for AI provider routing see [Local Model & AI Provider Configuration](./local-inference.md) and [Environment Variables](./environment-variables.md).

---

## Data Flow Overview

```mermaid
flowchart LR
  GH["GitHub Webhooks & PR Diffs"] -->|"HTTPS + HMAC-SHA256"| WH["Webhook Route (/api/webhooks/github)"]
  WH -->|"Payload queued (24h/48h TTL)"| REDIS["Redis / BullMQ"]
  REDIS --> WK["Scan Worker (scanEngine.ts)"]
  WK -->|"Filter .secureflowignore & contextLines"| MSK["Local Secret Masking (secret-masking.ts)"]
  MSK -->|"Masked chunks only + ZDR headers"| AI["AI Provider (Groq, OpenAI/Custom, Ollama/vLLM, or --no-ai)"]
  AI --> OUTMSK["Output Redaction (maskFindingText / maskSecrets)"]
  WK -->|"Deterministic rules"| OUTMSK
  OUTMSK -->|"Optional AES-256-GCM at rest"| DB["PostgreSQL (ScanResult, Finding, AuditLog, ApiToken hash)"]
  OUTMSK -->|"Masked annotations & summary"| PR["GitHub Check Runs & PR Comments"]
```

When a pull request is opened or updated on GitHub (or via repository scans):

1. **Webhook Ingestion**: [src/app/api/webhooks/github/route.ts](../src/app/api/webhooks/github/route.ts) validates the webhook signature, records delivery metadata, deduplicates replays, and places a job in Redis (BullMQ).
2. **File & PR Filtering**: The scan worker ([src/lib/queue/worker.ts](../src/lib/queue/worker.ts) and [src/lib/scanner/scanEngine.ts](../src/lib/scanner/scanEngine.ts)) checks `skipDrafts` / `skipAuthors` in base-branch `.secureflow.json`, then fetches only the pull request's changed files from GitHub.
3. **Default & Custom Ignores**: Files matching built-in `DEFAULT_IGNORE_PATTERNS` ([src/lib/armor/ignore-rules.ts](../src/lib/armor/ignore-rules.ts)) or repository base-branch `.secureflowignore` rules are excluded from LLM prompts (while still undergoing deterministic local secret pre-screening).
4. **Local Masking Before LLM Egress**: [src/lib/armor/scanner.ts](../src/lib/armor/scanner.ts) extracts changed diff hunks (plus configurable `contextLines`, default `5`), strips control characters, and runs `maskIngressFileContent()` ([src/lib/armor/secret-masking.ts](../src/lib/armor/secret-masking.ts)) before constructing LLM prompts.
5. **LLM Analysis & Verification**: Masked diff chunks are sent to the configured AI provider (`AI_PROVIDER`: `groq` default, `openai`, `custom`, or local `ollama` / `vllm`; see [Local Model & AI Provider Configuration](./local-inference.md) and [Environment Variables](./environment-variables.md)). Outbound cloud requests attach Enterprise Zero-Data-Retention headers ([src/lib/armor/zero-retention-config.ts](../src/lib/armor/zero-retention-config.ts)).
6. **Masking Before Persistence & Output**: Finding descriptions, code snippets, AI explanations, and remediations pass through `maskFindingText()` / `maskSecrets()` before being persisted to PostgreSQL (`Finding`, optionally encrypted at rest with AES-256-GCM) or posted back as GitHub check-run annotations and PR comments.

---

## Data Categories & Third-Party Recipients

| Data Category                              | Storage Location                                                                                                                                                                                            | Retention                                                                                                                                                                                        | Redaction Applied                                                                                                                                                                                                                                       | Third-Party Recipients                                                                                                                                                                                                  | Deletion / Erasure Path                                                                                                                                              |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Diff Content**                           | Transient in worker memory during scan; historical backtest diff slices in PostgreSQL (`stored_scan_inputs`)                                                                                                | **In-memory only** for live scans (never persisted unmasked in `ScanResult`); `stored_scan_inputs` retained with parent `Repository`                                                             | `.secureflowignore` & default ignore patterns excluded from LLM; restricted to changed hunks + `contextLines` (default `5`); control chars stripped; secrets, keys & internal URLs masked via `maskIngressFileContent()`                                | **Configured AI Provider** (`groq` with Zero-Data-Retention HTTP headers, `openai` / `custom`, or **none** when using local `ollama` / `vllm` or CLI `--no-ai`)                                                         | Local/cloud inference request is transient; self-host `AI_PROVIDER=ollama` / `vllm` for zero external egress; delete `Repository` to cascade `stored_scan_inputs`    |
| **Findings**                               | **PostgreSQL** (`ScanResult`, `Finding`, `RemediationPatch`, `FindingNote`, `FindingTriage`) and Redis `scan_cache` / `ScanCache`                                                                           | `ScanResult` + cascaded `Finding`: **180 days** (`SCAN_RESULT_RETENTION_DAYS`); `ScanCache`: TTL per entry (`SCAN_CACHE_TTL_SECONDS`, default `86,400s`)                                         | Finding descriptions, explanations, and remediations passed through `maskFindingText()` / `maskSecrets()` before persistence and PR reporting; `explanation` optionally encrypted at rest with AES-256-GCM (`ENCRYPTION_ENABLED=true`)                  | **GitHub Checks & PR Comments API** (masked summaries/annotations), optional **Outbound Webhooks** / Slack / email digests (metadata only, no code snippets), optional **ElevenLabs TTS** when Voice Alerts are enabled | `DELETE /api/findings/[id]`, `npm run retention -- --only=scanResult --apply`, or `Repository` / `User` cascade deletion                                             |
| **Snippets (`Finding.codeSnippet`)**       | **PostgreSQL** (`Finding.codeSnippet`)                                                                                                                                                                      | **Redacted after 90 days** (`FINDING_SNIPPET_REDACT_DAYS`, default `90`, min `1`), replaced with `[REDACTED — retention policy]`; `OPEN` findings retained until triaged                         | Masked with `maskSecrets()` prior to persistence (`[REDACTED_BY_THE_PROFESSOR]`); optionally encrypted at rest with AES-256-GCM (`ENCRYPTION_KEY`) when `ENCRYPTION_ENABLED=true`                                                                       | **None by default** outside database; Slack/Teams alerts and weekly digests omit snippets; GitHub inline comments/SARIF only receive masked snippets via `maskFindingText()`                                            | `npm run retention -- --only=findingSnippet --apply`, `DELETE /api/findings/[id]`, or parent `ScanResult` deletion                                                   |
| **Tokens & Credentials**                   | **PostgreSQL** (`ApiToken.tokenHash`, OAuth `Account`, encrypted `OutboundWebhook.secret` & integration settings); environment/secret files (`GITHUB_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET`, `GROQ_API_KEY`) | `ApiToken`: until `expiresAt` or `revokedAt`; OAuth `Account` / `Session`: until sign-out or account deletion; App env credentials: host-managed                                                 | `ApiToken` stores **only SHA-256 hash** (`hashApiToken()`) plus short display prefix; webhook/integration secrets encrypted with AES-256-GCM; error/log output scrubbed by `scrubCredentials()` / `sanitizeSetupErrorMessage()`                         | **GitHub API** (App JWT / installation token auth for repo access) and **configured AI Provider** (provider API key header)                                                                                             | Revoke tokens / delete webhooks in **Dashboard → Settings**; account self-deletion (`DELETE /api/privacy/account`) removes `ApiToken`, `Account`, and `Session` rows |
| **Audit Logs**                             | **PostgreSQL** (`AuditLog`, `AuditEventLedger`, `ArmorIQEnforcementLog`)                                                                                                                                    | `AuditLog`: **365 days** (`AUDIT_LOG_RETENTION_DAYS`)                                                                                                                                            | Sensitive metadata keys/values scrubbed recursively by `sanitizeAuditLogInput()`; **never** stores source code snippets or raw secrets; SHA-256 hash chain (`previousHash`, `entryHash`); `ArmorIQEnforcementLog.privacyLevel` defaults to `"REDACTED"` | **None** (stays in PostgreSQL; exportable only by authenticated owner/admin via Vault Logs UI / `/api/audit/export`)                                                                                                    | `npm run retention -- --only=auditLog --apply`; `DELETE /api/privacy/account` sets `AuditLog.userId = NULL` cleanly                                                  |
| **Inbound Webhook Payloads & Diagnostics** | **Redis / BullMQ** (`github-webhooks`, `github-webhooks-dlq`) and **PostgreSQL** (`WebhookEvent`, `webhook_deliveries`)                                                                                     | Redis completed jobs: **24h** (`86,400s`), failed: **48h** (`172,800s`); `WebhookDelivery`: **7d** (`WEBHOOK_DELIVERY_RETENTION_DAYS`); `WebhookEvent`: **30d** (`WEBHOOK_EVENT_RETENTION_DAYS`) | Signatures verified before enqueue; `WebhookDelivery` stores only delivery ID, outcome, reason codes & `<= 300`-char token-scrubbed error messages (never raw payload bodies)                                                                           | **None** (inbound only from GitHub)                                                                                                                                                                                     | Redis TTL expiry, Admin DLQ purge (`DELETE /api/webhooks/dlq`), or `npm run retention -- --apply`                                                                    |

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
- **Admin Installation Export & Verified Erasure (`Dashboard → Admin → Installation Settings`)**: Organization offboarding provides two separate, explicitly confirmed, audited admin actions in [src/lib/privacy/installation-erasure.ts](../src/lib/privacy/installation-erasure.ts):
  1. **Export Archive (`POST /api/admin/installations/[installationId]/export`)**: Requires typing `EXPORT <installationId>`, writes an `INSTALLATION_DATA_EXPORTED` audit log entry, and downloads a redacted JSON archive with a per-section SHA-256 manifest (`archiveSha256`).
  2. **Erase Data & Issue Signed Receipt (`POST /api/admin/installations/[installationId]/erase`)**: Requires typing `ERASE <installationId>`, deletes all tenant-scoped database rows (`Repository`, `PullRequest`, `ScanResult`, `Finding`, `FindingNote`, `RemediationPatch`, `FindingTriage`, `DismissalApprovalRequest`, `StoredScanInput`, `SuppressionRuleEvent`, repository-scoped `SuppressionRule` entries, `RepositoryGroupMember`, `RepositoryPolicyOverride`, `RepositoryPolicyRuleOverride`, `WebhookEvent`, `WebhookDelivery`, `ScanJob`, tenant `Notification`s, `AudioDebriefCache`, `ScanCache`, `InstallationSettings`, `InstallationTokenUsage`, `IdempotencyKey`, and `BackupIndexRecord`), clears Redis/in-memory tenant caches, removes queued/DLQ BullMQ jobs (`webhook`, `scan`, `sbom`), cleans configured backup index records (`BACKUP_INDEX_PATH`), records `INSTALLATION_DATA_ERASED`, and returns an HMAC-SHA256 signed receipt containing only category counts, deletion timestamp, content digest, and non-erasable notices (no source code, snippets, emails, or secrets).
- **What Cannot Be Erased (and Why)**:
  - **Hash-chained `AuditLog` & immutable `AuditEventLedger`**: Deleting historical audit rows would break SHA-256 hash chaining (`previousHash -> entryHash`) and Merkle checkpoints verified by `npm run audit:verify`. These records exclude code snippets and credentials (`sanitizeAuditLogInput()`), while deletion events (`INSTALLATION_DATA_ERASED`) remain provably recorded.
  - **Compliance Enforcement Ledger (`ArmorIQEnforcementLog`)**: Cryptographic policy proofs (`proofHash`, `signature`) remain immutable; tenant references (`scanJobId`, `findingId`) are unlinked (`NULL`) rather than deleted.
  - **Anonymized Security Telemetry (`SecurityEvent`)**: Stores irreversible source hashes (`sourceHash`) without code or tenant secrets for anti-abuse detection.
  - **Offline Point-in-Time Database Backups (`backups/*.dump`)**: Pre-existing compressed PostgreSQL dump files are immutable media artifacts until backup retention expires them; backup index entries (`backup_index_records` / manifest index) are removed immediately so deleted tenants are unindexed from restore catalogs.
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

- [Threat Model & STRIDE Analysis](./threat-model.md) — trust boundaries, masking defenses, and residual risks
- [Data Retention Policy](./data-retention.md) — purge CLI reference, configured retention defaults, and user erasure SQL
- [Environment Variables Reference](./environment-variables.md) — retention settings (`FINDING_SNIPPET_REDACT_DAYS`, `SCAN_RESULT_RETENTION_DAYS`, `AUDIT_LOG_RETENTION_DAYS`) and `AI_PROVIDER` options
- [Local Model & VRAM Configuration](./local-inference.md) — Ollama, vLLM, and air-gapped CLI/server setup
- [Architecture: Multi-Provider LLM Orchestration](./ARCHITECTURE.md#52-where-to-add-a-new-ai-provider) — supported AI providers (`groq`, `ollama`, `vllm`, `openai`, `custom`)
- [Finding Encryption at Rest](./security/finding-encryption.md) — AES-256-GCM configuration and key rotation
- [Deployment & Egress Hardening](./deployment.md) — Docker Compose, Helm, and Kubernetes `NetworkPolicy` isolation
- [Configurable PR Gate (`.secureflow.json`)](./gate-configuration.md) — `includeDefaults`, `contextLines`, `policyScopes`, `skipDrafts`, and `skipAuthors`

---

## Verified Code Sources

All behavioral statements above were checked directly against:

- Webhook ingestion & queue TTLs: [src/app/api/webhooks/github/route.ts](../src/app/api/webhooks/github/route.ts), [src/lib/queue/webhookQueue.ts](../src/lib/queue/webhookQueue.ts)
- File filtering, context extraction & masking: [src/lib/armor/ignore-rules.ts](../src/lib/armor/ignore-rules.ts), [src/lib/armor/scanner.ts](../src/lib/armor/scanner.ts), [src/lib/armor/secret-masking.ts](../src/lib/armor/secret-masking.ts), [src/lib/redaction.ts](../src/lib/redaction.ts)
- AI provider selection & ZDR headers: [src/ai/model-config.ts](../src/ai/model-config.ts), [src/ai/local-model.ts](../src/ai/local-model.ts), [src/lib/armor/zero-retention-config.ts](../src/lib/armor/zero-retention-config.ts)
- Persistence, encryption & retention: [prisma/schema.prisma](../prisma/schema.prisma), [src/lib/scanner/scan-persistence.ts](../src/lib/scanner/scan-persistence.ts), [src/lib/security/finding-encryption.ts](../src/lib/security/finding-encryption.ts), [src/lib/retention/policy.ts](../src/lib/retention/policy.ts), [src/lib/retention/purge.ts](../src/lib/retention/purge.ts)
- Tokens, audit minimization & privacy deletion: [src/lib/auth/api-token.ts](../src/lib/auth/api-token.ts), [src/lib/audit/minimization.ts](../src/lib/audit/minimization.ts), [src/lib/privacy/account-privacy.ts](../src/lib/privacy/account-privacy.ts)
