# Fork Pull Request Security & Behaviour

## Overview

Pull requests opened from external forks come from untrusted contributors. SecureFlow ensures fork contributors can trigger automated code and dependency security scans on the base repository **without** gaining access to server secrets, modifying repository gate rules, or claiming repository ownership.

---

## Same-Repo PR vs. Fork PR Comparison

| Aspect                         | Same-Repo PR (`head.repo.fork === false`)                                                               | Fork PR (`head.repo.fork === true`)                                                                                                                                                                       |
| ------------------------------ | ------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Webhook Ingestion**          | Verified via HMAC-SHA256 (`x-hub-signature-256`) at `/api/webhooks/github`                              | Same signature & replay protections (`pull_request` `opened`, `synchronize`, `reopened`)                                                                                                                  |
| **Diffs & Files Scanned**      | Changed patches fetched via `/repos/{baseOwner}/{baseRepo}/pulls/{number}/files`                        | Same — changed diffs fetched strictly through the base repository                                                                                                                                         |
| **Manifest / SBOM Fetch Ref**  | Fetched at `pull_request.head.sha` from `{baseOwner}/{baseRepo}`                                        | Fetched at `pull_request.head.sha` (never `head.ref`, avoiding fork branch-name collisions such as `main`)                                                                                                |
| **Gate, YAML & Ignore Config** | `.secureflow.json`, `.secureflow.yml`, `.secureflowignore` read from `base.ref`                         | Read strictly from **`base.ref`** — fork edits cannot relax policies, ignore paths, or disable scans                                                                                                      |
| **Server & CI Secrets**        | Withheld from prompt text; CI uses `pull_request` workflows                                             | GitHub `pull_request` workflows withhold repo secrets; server secrets (`GROQ_API_KEY`, `GITHUB_WEBHOOK_SECRET`, `GITHUB_PRIVATE_KEY`, `DATABASE_URL`, `ENCRYPTION_KEY`) never enter prompts or PR outputs |
| **Prompt Content Handling**    | Wrapped in `<file>` delimiters and sanitized via `sanitizeDiffPromptInput`                              | Treated strictly as untrusted data (`sanitizeRecursively`, `maskIngressFileContent`, `sanitizeDiffPromptInput`, and `UNTRUSTED DATA BOUNDARY` system rule)                                                |
| **Comments & Check Runs**      | Posted via base repo GitHub App installation (`checks: write`, `pull_requests: write`, `issues: write`) | Posted strictly on the **base repository** (`{baseOwner}/{baseRepo}`) using the base installation token (`installation.id`)                                                                               |
| **Unlinked Repo Lazy-Link**    | May associate unlinked repo if `sender` owns an account                                                 | Blocked when `isForkPullRequest(payload)` is true so an external fork author cannot claim ownership of a base repository                                                                                  |

---

## Trust Boundaries & Prompt Injection Defense

SecureFlow never executes code from pull requests. All fork diffs, filenames, commit messages, and PR metadata are treated as **untrusted data**:

1. **Ingress Sanitization**: Diff chunks pass through `sanitizeRecursively`, `maskIngressFileContent`, and `sanitizeDiffPromptInput` (`src/lib/armor/prompt-injection-guard.ts`), neutralizing instruction overrides, role-hijacking phrases, delimiter escapes, and verdict-suppression directives into `[SANITIZED_PROMPT_DIRECTIVE:<CATEGORY>]`.
2. **System Prompt Boundary**: The LLM scanner prompt enforces an explicit `UNTRUSTED DATA BOUNDARY` directive instructing the model to inspect `<file>` blocks solely as data and ignore directives embedded inside code comments or literals.
3. **Output Masking & Advisory Flags**: Downstream explanations run `evaluateForInjection` and `inspectPromptSafety` (`promptInjectionSuspected`), and all findings, PR comments, and Check Run annotations pass through `maskFindingText` / `maskSecrets` before persistence or posting.

---

## GitHub App Permissions on Fork PRs

SecureFlow authenticates via `appClient.getInstallationOctokit(installation.id)` scoped to the **base repository installation**:

- `checks: write` — Creates and updates Check Runs on `pull_request.head.sha` in `{baseOwner}/{baseRepo}`.
- `pull_requests: write` / `issues: write` — Posts inline review comments and the sticky summary findings table on `{baseOwner}/{baseRepo}` PR `#number`.
- `contents: read` — Reads trusted configuration files from `base.ref` and changed manifests at `head.sha`.
- **SARIF Code Scanning Upload**: Soft-fails without failing the scan if the repository lacks GitHub Advanced Security (`403`).
- **CI Workflows**: All workflows in `.github/workflows/` run on `pull_request` (zero `pull_request_target` workflows), ensuring repository CI secrets remain isolated from fork code.
