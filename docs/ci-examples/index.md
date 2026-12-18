# CI Workflow Examples Gallery

Ready-to-copy GitHub Actions workflow examples for adopting the **SecureFlow Action** (`action.yml`) and **SecureFlow CLI** (`secureflow-cli`) across real-world repository setups.

Every workflow in this directory uses:

- **Pinned action versions** (full 40-character commit SHAs instead of mutable `@vN` tags)
- **Explicit least-privilege `permissions`** scoped to only the tokens each job requires (`contents: read` by default)
- **Automated YAML linting** verified in CI via `npm run lint:ci-examples`

## Available Examples

| Workflow File                                  | Purpose                                                                                                             | Key Features                                                                                                                 |
| :--------------------------------------------- | :------------------------------------------------------------------------------------------------------------------ | :--------------------------------------------------------------------------------------------------------------------------- |
| [monorepo.yml](./monorepo.yml)                 | Scan monorepo workspaces independently in parallel using workspace path filters and scoped SecureFlow Action runs.  | Path triggers (`apps/**`, `packages/**`), matrix workspaces, single-comment control, per-workspace SARIF artifacts           |
| [matrix-builds.yml](./matrix-builds.yml)       | Run SecureFlow CLI scans across a Node.js LTS and OS build matrix with non-failing sibling legs and JUnit output.   | Multi-OS (`ubuntu-latest`, `macos-latest`), Node `22` / `24` LTS matrix, `--format junit`                                    |
| [caching.yml](./caching.yml)                   | Speed up repeated CI runs by caching npm packages and the local SecureFlow CLI scan cache across commits.           | `actions/setup-node` npm cache, `actions/cache` for `.secureflow/cache`, `--cache-ttl 7d`                                    |
| [fail-on-severity.yml](./fail-on-severity.yml) | Block builds on high or critical findings via `fail-on-severity` and publish SARIF alerts to GitHub Code Scanning.  | `fail-on-severity: high`, `security-events: write`, `github/codeql-action/upload-sarif`, artifact retention                  |
| [fork-prs.yml](./fork-prs.yml)                 | Safely scan untrusted fork pull requests with read-only permissions, zero secrets, and local SARIF artifact output. | Safe `pull_request` trigger (no `pull_request_target` head checkout), `contents: read`, no secrets, `comment-on-pr: "false"` |

## Security & Fork PR Guidance

- **Fork PR isolation**: Never combine `pull_request_target` with checking out `github.event.pull_request.head.sha`. Use [fork-prs.yml](./fork-prs.yml) with `pull_request`, `persist-credentials: false`, and `contents: read` permissions; deterministic local scanning works without `api-key` or `api-url`. See [Fork Pull Request Security](../fork-pull-requests.md) for server-side fork guarantees.
- **Pinning SecureFlow Action**: Replace or verify the commit SHA in `GauravKarakoti/SecureFlow@<sha>` against the latest signed release tag in your environment.
- **YAML validation**: Run `npm run lint:ci-examples` locally after modifying any file in `docs/ci-examples/` to verify YAML syntax, SHA pinning, and permission scoping.
