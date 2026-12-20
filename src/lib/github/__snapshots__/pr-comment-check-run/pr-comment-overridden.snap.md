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

<details>
<summary><b>🧹 History Rewrite Guidance (Rotate First)</b></summary>

> ⚠️ **Rewriting git history does NOT undo exposure if the commit was already pushed, forked, mirrored, or captured by CI/logs.**

1. **Rotate and revoke the secret first:** Immediately revoke and rotate the exposed credential at the provider before rewriting history. Anyone who pulled, forked, or scraped the commit may still hold the old secret.
2. **Rewrite git history (git filter-repo or BFG):**
   - Purge `src/legacy/seed.ts` with `git filter-repo`: `git filter-repo --invert-paths --path 'src/legacy/seed.ts' --force`
   - Or purge by file name with `BFG`: `bfg --delete-files 'seed.ts' repo.git`
   - Or scrub a specific literal via untracked `replacements.txt`: `git filter-repo --replace-text replacements.txt --force` or `bfg --replace-text replacements.txt repo.git`
   - Prune local reflogs: `git reflog expire --expire=now --all && git gc --prune=now --aggressive`
3. **Force-push and coordinate with collaborators:** Run `git push --force-with-lease --all && git push --force-with-lease --tags` and have collaborators re-clone or hard-reset so old commits are not re-pushed.
4. **Clear caches and re-verify:** Purge CI/CD artifact caches, PR check caches, and mirrors where the old commit may be cached. Contact GitHub Support if commit views remain cached by SHA, then run secureflow history to confirm history is clean.

</details>

---


📖 [Severity levels & PR blocking guide](https://secureflow-docs.netlify.app/severity-levels)
