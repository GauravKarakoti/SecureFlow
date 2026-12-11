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
