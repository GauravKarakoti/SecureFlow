# Default-Branch Baseline Scans

When a repository is connected via GitHub App `installation` (`created`) or `installation_repositories` (`added`), SecureFlow automatically queues a **baseline scan** of the repository's default branch. Teams can also re-trigger a baseline scan from the **Baseline Findings** tab on the Findings dashboard or from Repository Settings.

## File & Size Budget

To scan large repositories predictably without exhausting API rate limits or worker memory, default-branch scans enforce bounded budgets:

| Budget Control  | Default                    | Hard Maximum | Notes                                                                                                    |
| --------------- | -------------------------- | ------------ | -------------------------------------------------------------------------------------------------------- |
| `fileLimit`     | `50` files                 | `200` files  | Clamped per repository setting (`baselineFileLimit`).                                                    |
| `maxFileBytes`  | `100 KB` (`102,400` bytes) | `512 KB`     | Checked against Git tree `size` metadata before downloading content and verified on decoded UTF-8 bytes. |
| `maxTotalBytes` | `1 MB` (`1,048,576` bytes) | `5 MB`       | Cumulative content budget across all scanned files in a run.                                             |
| `timeBudgetMs`  | `60,000` ms                | —            | LLM chunked scanner timeout budget per run.                                                              |

## Filtering & Exclusions

Baseline scans only inspect **text files** and reuse the same exclusion rules as PR scans:

- Binary file extensions (images, archives, fonts, compiled artifacts, media, SQLite databases) and content containing NUL bytes or excessive control characters are skipped.
- Default lockfiles and generated/build directories (`node_modules/`, `dist/`, `build/`, `vendor/`, minified assets, etc.) are excluded via `DEFAULT_IGNORE_PATTERNS`.
- Repository `.secureflowignore` rules on the default branch are loaded and applied automatically.

## Isolation From PR Checks

- Findings produced by default-branch scans are stored with `source: BASELINE` (alongside `tag: "BASELINE"` and `isBaseline: true`) under the synthetic container `prNumber: 0`.
- Baseline scans **never** post or update GitHub Check Runs or PR review comments on pull requests.
- Baseline findings are surfaced in the dedicated **Baseline Findings (Default Branch)** tab on `/dashboard/findings`.

## Re-run Rate Limiting

Manual re-runs (`POST /api/baseline/rerun` or **Re-run baseline scan**) are rate-limited per repository:

- Default cooldown: `5 minutes` between manual re-runs per repository (configurable via `BASELINE_RERUN_COOLDOWN_MS`), plus a sliding hourly cap (`BASELINE_RERUN_MAX_PER_HOUR`, default `6`).
- Requests exceeding the limit receive `429 Too Many Requests` with a `Retry-After` header.
