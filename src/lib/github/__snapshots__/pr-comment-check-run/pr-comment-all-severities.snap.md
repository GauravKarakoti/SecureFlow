<!-- secureflow-report -->
### 🛡️ SecureFlow AI Security Report

Scanned commit: `0123456789abcdef0123456789abcdef01234567`
Scan time: `2026-12-01T12:00:00.000Z`

⚠️ Detected **5** potential issues matching your code policies. Please review them before merging.

#### 🔴 CRITICAL | **Secret** in `src/config/stripe.ts`
🔗 [View Finding Details](/dashboard/findings/f-crit)

> Live Stripe secret key committed in source configuration.

<details>
<summary><b>🛠️ View Remediation Suggestions (Verified Ready Fix)</b></summary>

Load the key from `process.env.STRIPE_SECRET_KEY` or your secret manager.

</details>

<details>
<summary><b>🧹 History Rewrite Guidance (Rotate First)</b></summary>

> ⚠️ **Rewriting git history does NOT undo exposure if the commit was already pushed, forked, mirrored, or captured by CI/logs.**

1. **Rotate and revoke the secret first:** Immediately revoke and rotate the exposed credential at the provider before rewriting history. Anyone who pulled, forked, or scraped the commit may still hold the old secret.
2. **Rewrite git history (git filter-repo or BFG):**
   - Purge `src/config/stripe.ts` with `git filter-repo`: `git filter-repo --invert-paths --path 'src/config/stripe.ts' --force`
   - Or purge by file name with `BFG`: `bfg --delete-files 'stripe.ts' repo.git`
   - Or scrub a specific literal via untracked `replacements.txt`: `git filter-repo --replace-text replacements.txt --force` or `bfg --replace-text replacements.txt repo.git`
   - Prune local reflogs: `git reflog expire --expire=now --all && git gc --prune=now --aggressive`
3. **Force-push and coordinate with collaborators:** Run `git push --force-with-lease --all && git push --force-with-lease --tags` and have collaborators re-clone or hard-reset so old commits are not re-pushed.
4. **Clear caches and re-verify:** Purge CI/CD artifact caches, PR check caches, and mirrors where the old commit may be cached. Contact GitHub Support if commit views remain cached by SHA, then run secureflow history to confirm history is clean.

</details>

---

#### 🟠 HIGH | **SQL Injection** in `src/db/users.ts`
🔗 [View Finding Details](/dashboard/findings/f-high)

📖 [How to fix](https://secureflow-docs.netlify.app/policies/enforce-parameterized-queries) — Use parameterized queries, prepared statements, or ORM query builders instead of concatenating raw SQL strings.

> Unsanitized user input interpolated into SQL query template.

<details>
<summary><b>🛠️ View Remediation Suggestions</b></summary>

Use parameterized prepared statements.

</details>

---

#### 🟡 MEDIUM | **CORS Misconfiguration** in `src/server.ts`
🔗 [View Finding Details](/dashboard/findings/f-med)

📖 [How to fix](https://secureflow-docs.netlify.app/policies/enforce-strict-cors-policies) — Explicitly specify trusted origin domain names instead of wildcard '*' origins, especially on authenticated endpoints.

> Wildcard CORS header combined with credentials enabled.

<details>
<summary><b>🛠️ View Remediation Suggestions</b></summary>

Restrict `origin` to an explicit allowlist.

</details>

---

#### 🔵 LOW | **Cookie Flag** in `src/auth/cookies.ts`
🔗 [View Finding Details](/dashboard/findings/f-low)

> Session cookie lacks explicit `SameSite=Lax` attribute.

<details>
<summary><b>🛠️ View Remediation Suggestions</b></summary>

Set `sameSite: 'lax'` on session cookies.

</details>

---

#### ⚪ NONE | **Informational Notice** in `src/utils/logger.ts`
🔗 [View Finding Details](/dashboard/findings/f-none)

> Structured debug logger traces non-sensitive request timing.

<details>
<summary><b>🛠️ View Remediation Suggestions</b></summary>

No urgent change required.

</details>

---


📖 [Severity levels & PR blocking guide](https://secureflow-docs.netlify.app/severity-levels)
