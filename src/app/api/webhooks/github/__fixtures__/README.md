# GitHub Webhook Fixtures

Sanitized sample payloads captured from real GitHub App webhook deliveries (`pull_request` and `installation` events) so tests validate against authentic GitHub JSON schemas rather than ad-hoc hand-written objects.

## Files

- `pull_request.opened.json` — PR opened (`action: "opened"`, triggers PR scan & head recording)
- `pull_request.fork.opened.json` — Fork PR opened from `fork-dev/sample-app` (`action: "opened"`, `head.repo.fork: true`, tests untrusted fork isolation & base-repo reporting)
- `pull_request.synchronize.json` — new commit pushed to PR head (`action: "synchronize"`, triggers PR + manifest scan)
- `pull_request.reopened.json` — closed PR reopened (`action: "reopened"`, triggers PR scan & head recording)
- `pull_request.closed.json` — merged PR closed (`action: "closed"`, `merged: true`, updates PR state metadata without running LLM scan)
- `pull_request.unknown-action.json` — non-scanned PR action (`action: "labeled"`, ignored cleanly without errors)
- `installation.created.json` — GitHub App installed (`action: "created"`, links selected repositories)
- `installation.deleted.json` — GitHub App uninstalled (`action: "deleted"`, deactivates repositories)
- `installation.unknown-action.json` — unsupported installation action (`action: "new_permissions_accepted"`, ignored cleanly without errors)
- `check_run.rerequested.json` — Check Run re-run requested from GitHub UI (`action: "rerequested"`, `check_run.name: "SecureFlow Scan"`, re-enqueues scan for same commit SHA)
- `check_run.foreign-app.json` — Check Run re-run requested for a third-party app (`action: "rerequested"`, ignored cleanly as `FOREIGN_CHECK`)
- `check_suite.rerequested.json` — Check Suite re-run requested from GitHub UI (`action: "rerequested"`, SecureFlow app, re-enqueues scan for same commit SHA)
- `check_suite.foreign-app.json` — Check Suite re-run requested for a third-party app (`action: "rerequested"`, ignored cleanly as `FOREIGN_CHECK`)

## Sanitization Rules

Every fixture **must** remain strictly sanitized before committing:

1. No real OAuth/GitHub tokens (`ghp_`, `gho_`, `ghs_`, `ghu_`, `github_pat_`), webhook secrets, or private keys.
2. No real email addresses (remove email fields or use `.invalid` addresses).
3. Replace organization logins, user logins, repository names, numeric IDs, and node IDs with synthetic placeholders (`example-org`, `octo-dev`, `sample-app`, `900001+`).
4. Replace commit SHAs with synthetic 40-character hex values and avoid private repository URLs (`private: false`).

## How to Refresh Fixtures

1. Trigger the event on a sandbox GitHub App repository.
2. In GitHub App settings, open **Advanced -> Recent Deliveries**, select the delivery, and copy the **Request -> Payload** JSON.
3. Replace sensitive fields according to the sanitization rules above (you can re-verify using `fixtures.test.ts`, which asserts no tokens, emails, or real credentials appear in any fixture).
4. Save the updated JSON under `src/app/api/webhooks/github/__fixtures__/` and run:
   ```bash
   npx vitest run src/app/api/webhooks/github/fixtures.test.ts src/lib/queue/worker-fixtures.test.ts
   ```
