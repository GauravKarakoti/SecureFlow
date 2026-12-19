<!-- secureflow-report -->
### 🛡️ SecureFlow AI Security Report

Scanned commit: `0123456789abcdef0123456789abcdef01234567`
Scan time: `2026-12-01T12:00:00.000Z`

⚠️ Detected **1** potential issues matching your code policies. Please review them before merging.

#### 🔴 CRITICAL | **Hardcoded Credential** in `docker-compose.yml`
🔗 [View Finding Details](/dashboard/findings/f-block-1)

> Default `admin/admin` database credential pair detected.

<details>
<summary><b>🛠️ View Remediation Suggestions</b></summary>

Inject database credentials from environment variables or a secret manager.

</details>

---


📖 [Severity levels & PR blocking guide](https://secureflow-docs.netlify.app/severity-levels)
