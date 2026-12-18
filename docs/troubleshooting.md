# Troubleshooting Guide

Use this guide when SecureFlow pull request scans, GitHub Check Runs, PR comments, or webhook deliveries behave unexpectedly.

> [!CAUTION]
> **Never paste secrets or credentials into GitHub issues or support threads.**
> When reporting a problem, **do not** share `GITHUB_WEBHOOK_SECRET`, `GITHUB_PRIVATE_KEY`, `GITHUB_CLIENT_SECRET`, `GROQ_API_KEY`, `AUTH_SECRET`, `DATABASE_URL`, `DATABASE_POOL_URL`, GitHub installation tokens, or raw webhook payloads from private repositories. Share only HTTP status codes, `X-GitHub-Delivery` UUIDs, symptom descriptions, and redacted error messages.

---

## Quick Health Checks

Before digging into individual symptoms, verify these four checkpoints:

1. **Server & Worker health**: Open `http://localhost:9002/api/health` (or your deployed `/api/health`) and run:
   ```bash
   npx secureflow doctor
   ```
2. **Permissions & Webhook Diagnostics**: Check `/admin` and `/dashboard/settings` in SecureFlow for missing GitHub App permission banners or delivery failure codes.
3. **Background Worker**: Confirm Redis (`REDIS_URL`) and the scan worker (`npm run worker`) are running unless inline webhook execution is intentionally enabled.
4. **Permissions Reference**: Compare your GitHub App configuration against the [GitHub App Permissions & Events Reference](./permissions.md).

---

## Common Symptoms (Symptom → Cause → Fix)

### 1. No PR comment or Check Run appears when opening or pushing to a PR

- **Symptom**: You open or update a pull request, yet neither the `SecureFlow Scan` Check Run nor a summary PR comment appears.
- **Likely Cause**:
  - The GitHub App is not subscribed to the `Pull request` webhook event.
  - The GitHub App installation is scoped only to selected repositories and does not include this repo.
  - The repository is toggled inactive inside SecureFlow (`/dashboard/repositories` or `/dashboard/settings`).
  - BullMQ queue jobs are piling up because the worker process (`npm run worker`) or Redis (`REDIS_URL`) is down.
- **Fix**:
  1. In GitHub App **Permissions & events → Subscribe to events**, ensure **Pull request** (and **Check run**, **Check suite**, **Installation**, **Installation repositories**) are checked.
  2. Open **GitHub → Settings → Installations → Configure** for your app and add the repository under **Repository access**.
  3. Confirm the repository is marked **Active** in SecureFlow and check [Recent Deliveries](#how-to-inspect-and-redeliver-webhooks-in-github) for delivery status.
  4. Verify Redis is reachable and `npm run worker` is running.

---

### 2. Webhook delivery fails with `401 Unauthorized` (Signature mismatch)

- **Symptom**: GitHub **Recent Deliveries** shows `401` with `Invalid signature` or `Missing X-Hub-Signature-256`, or a newly registered webhook fails GitHub's `ping` check.
- **Likely Cause**:
  - `GITHUB_WEBHOOK_SECRET` in `.env` does not match the **Webhook secret** saved in your GitHub App settings (common issues: trailing spaces, stray quotes, old shell environment variables, or hitting an older deployment).
  - Secret rotation replaced the active secret without allowing grace overlap.
- **Fix**:
  1. Generate a fresh random secret (for example, `openssl rand -hex 20`) and save it cleanly in both `.env` (`GITHUB_WEBHOOK_SECRET`) and GitHub App **Webhook secret**.
  2. During zero-downtime secret rotation, set `GITHUB_WEBHOOK_SECRET` to the new secret and `GITHUB_WEBHOOK_SECRET_PREVIOUS` to the previous secret (see [Environment Variables](./environment-variables.md)).
  3. Restart the Next.js server and worker so they pick up the updated environment variable, then **Redeliver** the failed webhook from GitHub.

---

### 3. `403 Forbidden` or `Resource not accessible by integration` posting comments or Check Runs

- **Symptom**: Scans run in logs, but posting PR comments, inline review suggestions, or `SecureFlow Scan` Check Runs fails with `403` (`Resource not accessible by integration`).
- **Likely Cause**:
  - One or more required repository permissions are missing or set to **No access** / **Read-only**:
    - Missing `Checks: Read & write` (`checks: write`) → Check Run creation/update fails.
    - Missing `Issues: Read & write` (`issues: write`) → PR summary comments (`issues.createComment` / `updateComment`) fail.
    - Missing `Pull requests: Read & write` (`pull_requests: write`) → PR review comments or `REQUEST_CHANGES` reviews fail.
    - Missing `Contents: Read-only` (`contents: read`) → Fetching `.secureflow.json` or `.secureflowignore` from `base.ref` fails.
  - You updated GitHub App permissions recently, and the repository/organization owner has not accepted the **Review & Accept new permissions** prompt yet.
- **Fix**:
  1. Verify permissions against [GitHub App Permissions & Events Reference](./permissions.md):
     - `Checks`: **Read and write**
     - `Pull requests`: **Read and write**
     - `Issues`: **Read and write**
     - `Contents`: **Read-only**
  2. Open **GitHub → Settings → Integrations → GitHub Apps → Configure** (or check the org email/banner) and **Accept** pending permission updates.
  3. Inspect `/admin` in SecureFlow to verify the runtime permission auditor reports green.

---

### 4. `403` / `404` Warning on GitHub Code Scanning (SARIF Upload)

- **Symptom**: PR Check Runs complete normally, but a repository warning in `/dashboard/settings` reports SARIF upload failures (`403` or `404`).
- **Likely Cause**:
  - The GitHub App lacks the optional **Code scanning alerts: Read and write** (`security_events: write`) permission, or the target is a **private repository** without GitHub Advanced Security (GHAS) enabled.
- **Fix**:
  1. Grant `Code scanning alerts: Read and write` if you want alerts in the repository's **Security → Code scanning** tab, and confirm GHAS is enabled for private repositories.
  2. Otherwise disable **Publish findings to GitHub Code Scanning** for that repository in `/dashboard/settings` to clear the warning; PR Check Runs and comments continue to work without it.

---

### 5. Webhooks never arrive in SecureFlow (Timeout, `404`, or Connection Refused)

- **Symptom**: GitHub **Recent Deliveries** shows timed-out connections, DNS failures, `404 Not Found`, or nothing reaches local dev logs.
- **Likely Cause**:
  - **Webhook URL** in GitHub App settings points to `http://localhost:9002` (unreachable by GitHub), omits `/api/webhooks/github`, or uses an expired `ngrok` URL.
  - The **Active** checkbox under GitHub App **Webhook** settings is unchecked.
  - A firewall, ingress rule, or `GITHUB_WEBHOOK_ALLOWED_CIDRS` / proxy setting rejects GitHub's webhook source IPs.
- **Fix**:
  1. Ensure **Active** is checked and **Webhook URL** ends with `/api/webhooks/github` (for local dev, start `ngrok http 9002` and set `https://<id>.ngrok-free.app/api/webhooks/github`).
  2. Confirm `GET <origin>/api/health` returns `200` from the public internet.
  3. If running behind a reverse proxy or load balancer, ensure forwarded IP headers and timeout settings match [Deployment & Egress Hardening](./deployment.md).

---

### 6. `GITHUB_PRIVATE_KEY` parse error or `401 Bad credentials` on installation auth

- **Symptom**: Worker logs report invalid PEM/ASN.1 private key errors or GitHub API responds with `401 Bad credentials` when authenticating as the GitHub App installation.
- **Likely Cause**:
  - Multi-line `.pem` contents were pasted into `.env` with literal line breaks or Windows `\r` characters instead of escaped `\n` sequences.
  - `GITHUB_APP_ID` belongs to a different GitHub App than the `.pem` key.
  - Host system clock drift exceeds ~60 seconds, causing GitHub to reject signed App JWTs.
- **Fix**:
  1. Re-format your downloaded `.pem` file into single-line escaped format:
     ```bash
     awk 'NF {sub(/\r/, ""); printf "%s\\n",$0;}' your-app.pem
     ```
  2. Confirm `GITHUB_APP_ID` matches the **App ID** on the same GitHub App page where the key was generated.
  3. Synchronize system NTP time and verify credentials with `npx secureflow doctor`.

---

### 7. Check Run stays stuck on `Queued` or `⏳ Evaluating...`

- **Symptom**: GitHub shows `SecureFlow Scan — Scan queued` or an indefinite `⏳ SecureFlow AI Security Scan` comment that never finishes.
- **Likely Cause**:
  - Webhook admission succeeded, but no background worker (`npm run worker`) is running to process BullMQ jobs.
  - `REDIS_URL` is unreachable from the worker, or the worker crashed mid-job due to OOM / missing AI provider credentials (`GROQ_API_KEY`).
  - `GROQ_API_KEY` is missing or rate-limited and retries are backing off (check [Operator Runbook](./runbook.md)).
- **Fix**:
  1. Start `npm run worker` and verify `REDIS_URL` connectivity.
  2. Check worker logs for provider/AI errors (`GROQ_API_KEY`, model deprecation, or rate limits).
  3. Click **Re-run** on the PR Check Run (requires `Check run` & `Check suite` event subscriptions) or comment `/secureflow rescan` on the PR.

---

### 8. Pull request scan is skipped with `SecureFlow — Scan Skipped`

- **Symptom**: Check Run completes immediately as `neutral` (`SecureFlow — Scan Skipped`) with no security analysis or findings comment.
- **Likely Cause**:
  - The PR is currently a **draft** and `skipDrafts: true` is enabled in base-branch `.secureflow.json`, dashboard settings, or installation baseline settings.
  - The PR carries a skip label (`skip-secureflow` / `secureflow-skip`) or the author matches `skipAuthors` (e.g., `dependabot[bot]`).
  - The installation reached its monthly token budget with `PAUSE_SCANS` configured.
- **Fix**:
  1. Read the Check Run summary text — it states the exact skip reason.
  2. Mark the PR **Ready for review**, remove any skip label and push/re-run, or update `skipDrafts`, `skipLabels`, `skipAuthors`, or token budget caps in `/dashboard/settings`, `/admin/settings`, or base-branch `.secureflow.json` (see [Gate Configuration](./gate-configuration.md)).

---

### 9. Check Run details links are missing or GitHub OAuth sign-in fails (`400` / `403`)

- **Symptom**: Dashboard links in Check Run summaries/`details_url` are omitted, or logging into SecureFlow fails with GitHub `redirect_uri_mismatch` or CSRF errors.
- **Likely Cause**:
  - `NEXT_PUBLIC_APP_URL` or `AUTH_URL` is unset or does not match the exact origin/port in your browser.
  - The GitHub App's **Callback URL** does not match `<origin>/api/auth/callback/github`.
- **Fix**:
  1. Set `NEXT_PUBLIC_APP_URL` and `AUTH_URL` to your exact app URL (e.g. `http://localhost:9002` in local dev) without trailing slashes.
  2. Update **User authorization callback URL** in GitHub App settings to `<origin>/api/auth/callback/github` and verify `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET`.

---

### 10. Clean scans do not post a comment (`commentOnClean` is off) or stale comments remain

- **Symptom**: A PR with zero vulnerabilities updates the `SecureFlow Scan` Check Run to green (`success`), but posts no PR comment — or only updates an earlier findings comment.
- **Likely Cause**:
  - `commentOnClean` is set to `false` in base-branch `.secureflow.json` or repository Dashboard Settings (`/dashboard/settings`) to reduce comment noise on clean PRs.
- **Fix**:
  - If you want clean-scan comments enabled, set `"commentOnClean": true` in `.secureflow.json` or toggle **Comment on Clean Scans** back on in `/dashboard/settings`.

---

## How to Inspect and Redeliver Webhooks in GitHub

GitHub records every webhook delivery attempt (including response status codes and bodies) so you can diagnose issues without guessing:

### Inspecting `Recent Deliveries`

1. Navigate to your GitHub App settings:
   - Personal account: **GitHub → Settings → Developer settings → GitHub Apps → _Your App_ → Advanced**
   - Organization account: **Organization → Settings → Developer settings → GitHub Apps → _Your App_ → Advanced**
2. Scroll to **Recent Deliveries**. Each entry shows the delivery UUID (`X-GitHub-Delivery`), event name (`pull_request`, `check_run`, `ping`, etc.), timestamp, and status icon (`✓` for `2xx`, `✗` for `4xx`/`5xx`/timeout).
3. Click any delivery row and inspect two tabs:
   - **Request**: Verify the `X-GitHub-Event` header matches what you expect (`pull_request`), confirm `X-Hub-Signature-256` is present, and inspect the repository/action (`opened`, `synchronize`, `rerequested`).
   - **Response**: Read the HTTP status code (`401`, `403`, `413`, `500`) and SecureFlow's JSON response body (`error` / `message` / `status`).

### Redelivering Webhooks Safely

1. Fix the underlying server issue first (for example, update `GITHUB_WEBHOOK_SECRET`, accept GitHub App permissions, or start `npm run worker`) and restart SecureFlow if you edited `.env`.
2. In **Recent Deliveries**, click **Redeliver** at the top-right of the delivery panel and confirm.
3. Note on deduplication: SecureFlow deduplicates by `X-GitHub-Delivery` UUID once a webhook has already been accepted and processed.
   - Redelivering a **failed** (`4xx`/`5xx`/timeout) delivery re-runs admission and queues the scan.
   - To trigger a fresh scan on a **previously succeeded** delivery, click **Re-run** on the PR's `SecureFlow Scan` Check Run in GitHub (requires `Check run` / `Check suite` event subscriptions), comment `/secureflow rescan`, or push a new commit.

---

## Opening a Bug Report Safely

If none of the fixes above resolve the issue, open an issue and include **only redacted diagnostics**:

- SecureFlow version / commit SHA and Node.js version (`node -v`).
- Outcome of `npx secureflow doctor` (after confirming zero secrets appear).
- Exact symptom from this page, the HTTP status code from GitHub **Recent Deliveries**, and the `X-GitHub-Delivery` UUID (never paste full raw headers or `.env` files).
- Relevant server/worker log lines with any tokens, URLs containing credentials, or private source snippets redacted.

---

## Related Documentation

- [Local Development Setup Guide](./setup.md)
- [GitHub App Permissions & Events Reference](./permissions.md)
- [Environment Variables Reference](./environment-variables.md)
- [Operator Runbook](./runbook.md)
- [Configurable PR Gate (`.secureflow.json`)](./gate-configuration.md)
