<!-- secureflow-report -->
### 🛡️ SecureFlow AI Security Report

Scanned commit: `0123456789abcdef0123456789abcdef01234567`
Scan time: `2026-12-01T12:00:00.000Z`

⚠️ Detected **1** potential issues matching your code policies. Please review them before merging.

> ⚠️ **2 file(s) were not scanned** (too large or scan deadline exceeded):
> - `assets/bundle.min.js` (File size exceeds 500 KB limit)
> - `src/generated/schema.ts` (Scan time budget exceeded)

⚠️ **Partial Scan Coverage**: Only 12 of 14 files were scanned before hitting limits.

#### 🟡 MEDIUM | **Open Redirect** in `src/routes/callback.ts`
> Redirect destination derived from unvalidated `next` query parameter.

<details>
<summary><b>🛠️ View Remediation Suggestions</b></summary>

Validate redirect targets against an allowlist of relative paths.

</details>

---


📖 [Severity levels & PR blocking guide](https://secureflow-docs.netlify.app/severity-levels)
