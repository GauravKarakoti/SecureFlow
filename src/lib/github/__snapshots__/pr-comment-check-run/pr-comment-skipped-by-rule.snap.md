<!-- secureflow-report -->
### 🛡️ SecureFlow AI Security Report

Scanned commit: `0123456789abcdef0123456789abcdef01234567`
Scan time: `2026-12-01T12:00:00.000Z`

⚠️ Detected **1** potential issues matching your code policies. Please review them before merging.

ℹ️ **4 files** skipped by default ignore patterns.

🛡️ **2 previously dismissed** finding(s) were suppressed for this repository.

🛡️ **3** finding(s) were suppressed by installation suppression rule(s).

🔕 **1** finding(s) suppressed via inline directives.

⚠️ **1** inline suppression directive(s) rejected or ignored.

#### 🔵 LOW | **Weak Hash** in `src/utils/checksum.ts`
📖 [How to fix](https://secureflow-docs.netlify.app/policies/deprecate-weak-hashing-algorithms) — Migrate from MD5 and SHA-1 to SHA-256/SHA-512 for integrity checksums, and use Argon2id or bcrypt for password hashing.

> MD5 digest used for file checksum comparison.

<details>
<summary><b>🛠️ View Remediation Suggestions</b></summary>

Use SHA-256 via `crypto.createHash('sha256')`.

</details>

---

### 🔕 Suppressed Findings (1)

- 🟡 MEDIUM | **Insecure HTTP** in `src/dev/mock-server.ts:14` — reason: local development test server only (expires 2027-01-01)

### ⚠️ Rejected / Ignored Suppressions (1)

- Directive in `src/payments/checkout.ts:42`: Inline suppression of CRITICAL findings requires an expiration date.

### ⚠️ Expired Ignore Rules (1)

- ⚠️ ignore rule `legacy/auth.ts` expired on 2026-10-01 — reason: Temporary migration exception


📖 [Severity levels & PR blocking guide](https://secureflow-docs.netlify.app/severity-levels)
