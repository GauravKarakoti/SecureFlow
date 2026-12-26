# GitHub App Permissions & Events Reference

SecureFlow follows the principle of least privilege. Installations require only the permissions necessary to inspect pull requests, deliver security findings, and report gate decisions.

This document serves as the authoritative source of truth for GitHub App permissions and event subscriptions. The machine-readable [`app-manifest.json`](../app-manifest.json) used by `npm run github:app:setup` is verified against this specification by automated tests.

---

## Permission & Event Matrix

| Feature                                        | Category   | Minimal Permission | Access Level | Webhook Events                                                                               | API Endpoints Used                                                                                                                                                                                                                                                      | Why It's Needed                                                                                                                                                |
| :--------------------------------------------- | :--------- | :----------------- | :----------- | :------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Pull Request Scanning**                      | Core       | `pull_requests`    | `write`      | `pull_request` (`opened`, `synchronize`, `reopened`, `ready_for_review`, `closed`, `edited`) | `GET /repos/{owner}/{repo}/pulls/{pull_number}`, `GET /repos/{owner}/{repo}/pulls/{pull_number}/files`                                                                                                                                                                  | Read pull request metadata (including draft status and labels), head/base branch references, and changed file diffs.                                           |
| **Repository Contents Inspection**             | Core       | `contents`         | `read`       | —                                                                                            | `GET /repos/{owner}/{repo}/contents/{path}`                                                                                                                                                                                                                             | Retrieve manifest files (`package.json`, `requirements.txt`, `.secureflow.json`) and source files for SBOM generation and deterministic scanning.              |
| **Check Runs & Status Reporting**              | Core       | `checks`           | `write`      | `check_run`, `check_suite`                                                                   | `POST /repos/{owner}/{repo}/check-runs`, `PATCH /repos/{owner}/{repo}/check-runs/{check_run_id}`                                                                                                                                                                        | Create and update security check runs, display pass/fail/review verdicts and finding annotations directly on GitHub pull requests.                             |
| **App & Repository Metadata**                  | Core       | `metadata`         | `read`       | —                                                                                            | `GET /repos/{owner}/{repo}`, `GET /app/installations/{installation_id}/repositories`                                                                                                                                                                                    | Identify repository names, default branches, and repository visibility. Note: GitHub includes `metadata: read` on all GitHub Apps by default.                  |
| **Sticky PR Comments & Discussions**           | Review     | `issues`           | `write`      | —                                                                                            | `GET /repos/{owner}/{repo}/issues/{issue_number}/comments`, `POST /repos/{owner}/{repo}/issues/{issue_number}/comments`, `PATCH /repos/{owner}/{repo}/issues/comments/{comment_id}`, `DELETE /repos/{owner}/{repo}/issues/comments/{comment_id}`                        | Post, collapse, and update single summary findings table and sticky triage comments on pull requests.                                                          |
| **Pull Request Status Labels** _(Optional)_    | Review     | `issues`           | `write`      | —                                                                                            | `GET /repos/{owner}/{repo}/issues/{issue_number}/labels`, `POST /repos/{owner}/{repo}/issues/{issue_number}/labels`, `DELETE /repos/{owner}/{repo}/issues/{issue_number}/labels/{name}`, `GET /repos/{owner}/{repo}/labels/{name}`, `POST /repos/{owner}/{repo}/labels` | Optionally create on demand and swap `secureflow: blocked`, `secureflow: warnings`, and `secureflow: clean` labels on scanned pull requests.                   |
| **Suggested Code Fixes & Reviews**             | Review     | `pull_requests`    | `write`      | —                                                                                            | `POST /repos/{owner}/{repo}/pulls/{pull_number}/reviews`, `GET /repos/{owner}/{repo}/pulls/{pull_number}/comments`                                                                                                                                                      | Submit inline code comments and automated remediation diffs directly into the GitHub PR Review interface.                                                      |
| **Pull Request Blocking Reviews** _(Optional)_ | Review     | `pull_requests`    | `write`      | —                                                                                            | `GET /repos/{owner}/{repo}/pulls/{pull_number}/reviews`, `POST /repos/{owner}/{repo}/pulls/{pull_number}/reviews`, `PUT /repos/{owner}/{repo}/pulls/{pull_number}/reviews/{review_id}/dismissals`                                                                       | Submit `REQUEST_CHANGES` reviews on `CRITICAL` findings when enabled and dismiss SecureFlow's own earlier review once findings are resolved.                   |
| **Automated Finding Issues** _(Optional)_      | Triage     | `issues`           | `write`      | —                                                                                            | `POST /repos/{owner}/{repo}/issues`                                                                                                                                                                                                                                     | Automatically create standalone GitHub issues for unassigned Critical findings or scheduled compliance SLAs.                                                   |
| **Code Scanning SARIF Alerts** _(Optional)_    | Security   | `security_events`  | `write`      | —                                                                                            | `POST /repos/{owner}/{repo}/code-scanning/sarifs`                                                                                                                                                                                                                       | Publish findings directly to GitHub Advanced Security / Security tab via SARIF v2.1.0 format. _(Optional: requires GitHub Advanced Security on private repos)_ |
| **Merge Queue Integration** _(Optional)_       | CI/CD      | `checks`           | `write`      | `merge_group`                                                                                | `GET /repos/{owner}/{repo}/compare/{basehead}`                                                                                                                                                                                                                          | Compare commits and run required checks on temporary merge groups (`gh-readonly-queue/...`).                                                                   |
| **Installation & Repo Sync**                   | Management | `metadata`         | `read`       | `installation`, `installation_repositories`                                                  | `GET /user/installations`, `GET /installation/repositories`                                                                                                                                                                                                             | Track new installations and repository permission updates automatically upon app install/uninstall.                                                            |

---

## Minimal Permissions for Default Setup

For a standard installation of SecureFlow (Pull Request Scanning, Check Runs, and Sticky Comments):

1. **Repository Permissions**:
   - `Checks`: **Read and write** (`checks: write`)
   - `Contents`: **Read-only** (`contents: read`)
   - `Issues`: **Read and write** (`issues: write`)
   - `Pull requests`: **Read and write** (`pull_requests: write`)
   - `Metadata`: **Read-only** (`metadata: read`) — granted automatically by GitHub

2. **Optional Repository Permissions**:
   - `Code scanning alerts`: **Read and write** (`security_events: write`) — required only if opting in to export findings to GitHub Security Tab via SARIF.

3. **Event Subscriptions**:
   - `Pull request` (`pull_request` — handles `opened`, `synchronize`, `reopened`, `ready_for_review`, `closed`, `edited`)
   - `Check run` (`check_run`)
   - `Check suite` (`check_suite`)
   - `Merge group` (`merge_group`)
   - `Installation` (`installation`)
   - `Installation repositories` (`installation_repositories`)

---

## High-Risk Unused Permissions

SecureFlow **never** requires or requests administrative or secret-access permissions. If any of the following permissions are granted, the runtime auditor will flag them as excessive:

- `administration`
- `actions`
- `secrets`
- `workflows`
- `organization_administration`
- `organization_secrets`
- `members`

---

## Runtime Verification & Auditing

SecureFlow continuously audits its granted permissions at runtime:

- **Missing Permissions**: If permissions required by enabled features are missing, SecureFlow surfaces warnings in the **Admin Dashboard** (`/admin`), the **Admin Installation Settings** (`/admin/settings`), and the **First-Run Checklist** (`/dashboard`).
- **Extra Permissions**: If excess permissions are granted (e.g., `administration: write`, `secrets: write`, `workflows: write`) that SecureFlow never uses, a warning banner is shown highlighting unnecessary attack surface.
