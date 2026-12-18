<!-- secureflow-report -->
### 🛡️ SecureFlow AI Security Report

Scanned commit: `0123456789abcdef0123456789abcdef01234567`
Scan time: `2026-12-01T12:00:00.000Z`

> ⚠️ **SECURITY GATE OVERRIDDEN** by @security-lead
> **Reason:** Approved emergency hotfix for P0 incident #991
> **Expires:** 2026-12-01T14:00:00.000Z

⚠️ Detected **1** potential issues matching your code policies. Please review them before merging.

#### 🔴 CRITICAL | **Secret** in `src/legacy/seed.ts`
> Static fallback secret detected.

<details>
<summary><b>🛠️ View Remediation Suggestions</b></summary>

Remove fallback literal and read from secret manager.

</details>

---


📖 [Severity levels & PR blocking guide](https://secureflow-docs.netlify.app/severity-levels)
