# Repository YAML Configuration (`.secureflow.yml`)

Teams can version exclusion rules, per-policy overrides, and severity reporting thresholds alongside their source code using `.secureflow.yml` at the repository root. This lets monorepos, service repos, and docs-only repositories review rule changes through pull requests instead of managing settings solely in the dashboard.

## Example Configuration

An installable starter file is available at [`docs/examples/.secureflow.yml`](./examples/.secureflow.yml):

```yaml
version: 1

# Minimum finding severity to report (CRITICAL, HIGH, MEDIUM, LOW)
minSeverity: MEDIUM

# Glob patterns excluded from diffs sent to the LLM
ignore:
  - "docs/**"
  - "**/*.md"
  - "dist/**"
  - "coverage/**"
  - "tests/fixtures/**"

# Per-policy overrides applied over dashboard policies
policies:
  enforce-parameterized-queries: true
  flag-known-vulnerable-dependencies: true
  prevent-pii-logging: false
```

## Security & Trust Boundary

- **Loaded exclusively from the PR base branch**: During pull request scans, SecureFlow fetches `.secureflow.yml` from `pull_request.base.ref` (never from the PR head commit or head branch).
- **Changes take effect only after merge**: A pull request that adds, edits, or disables checks in `.secureflow.yml` is still evaluated under the base branch configuration until that PR is merged.

## Supported Fields (Zod-Validated)

| Field                         | Type                                                                                                                                     | Description                                                                                                                              |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `version`                     | `1` or `"1"` _(optional)_                                                                                                                | Schema version (`1`).                                                                                                                    |
| `ignore` _(or `ignorePaths`)_ | `string[]` _(optional)_                                                                                                                  | Non-empty glob patterns excluded from the PR diff sent to the LLM. Additive to `.secureflowignore` and built-in default ignores.         |
| `minSeverity`                 | `"CRITICAL" \| "HIGH" \| "MEDIUM" \| "LOW"` _(optional, case-insensitive)_                                                               | Minimum finding severity to report. Findings below this threshold are filtered from PR comments, check runs, and persisted scan results. |
| `policies`                    | `Record<string, boolean \| "enabled" \| "disabled" \| { enabled: boolean }>` or `{ enable?: string[], disable?: string[] }` _(optional)_ | Per-policy overrides keyed by policy ID, slug (with or without `.md`), or name. Overrides dashboard policies for this repository.        |

Unknown top-level keys, invalid severities, malformed globs, tabs in indentation, or YAML syntax errors fail strict Zod validation.

## Precedence & Error Handling

1. **Base-branch trust**: Unmerged PR head edits to `.secureflow.yml` are ignored.
2. **Validation & safe fallback**: If `.secureflow.yml` fails YAML parsing or Zod validation, SecureFlow **does not fail the scan**. Instead, it posts a clear PR comment listing the validation errors and falls back to the repository/user dashboard policies.
3. **Policy precedence**: Built-in defaults → Dashboard user/org policies → Base-branch `.secureflow.yml` `policies` overrides → Path-scoped `.secureflow.json` `policyScopes`.
4. **Ignore precedence**: Built-in defaults + `.secureflowignore` + `.secureflow.yml` `ignore` globs are combined so matched files are excluded from LLM analysis.

## CLI Integration (`--init` & `validate`)

Generate starter repository config files (`.secureflow.json`, `.secureflow.yml`, and `.secureflowignore`):

```bash
npx secureflow --init
npx secureflow --init --husky --severity HIGH --ignore "docs/**,**/*.md" --force
```

Validate `.secureflow.yml` locally or in CI before merging:

```bash
npx secureflow validate .secureflow.yml
# Or validate all detected config files (.secureflow.json, .secureflow.yml, .secureflowignore)
npx secureflow validate
```
