# CLI Package Provenance & Supply Chain Verification (`secureflow-cli`)

Just as SecureFlow container images are cryptographically signed with Sigstore Cosign and SLSA provenance (see [Deployment & Egress Hardening Guide](./deployment.md#8-container-image-verification--supply-chain-security-cosign--slsa-provenance-1926)), every official release of `secureflow-cli` on npm is published with **npm SLSA provenance attestations** generated via GitHub Actions OIDC (`id-token: write`).

This proves cryptographically:

1. **Source Repository**: The package was built from `https://github.com/GauravKarakoti/SecureFlow`.
2. **Exact Commit & Workflow**: Which commit SHA and workflow file (`.github/workflows/publish-cli.yml`) built and uploaded the tarball.
3. **Trusted Environment**: The release ran inside the protected GitHub Deployment Environment (`npm-publish`).
4. **Public Transparency Log**: The build certificate and signature are recorded in the public Sigstore Rekor transparency log.

---

## 1. Verifying Provenance as a Consumer

### Check the Provenance Badge on npm

Open [`secureflow-cli` on npmjs.com](https://www.npmjs.com/package/secureflow-cli). Verified releases display a **Provenance** badge at the bottom of the package page and next to each version under **Versions**, linking directly to:

- **Source & Commit** (`GauravKarakoti/SecureFlow` at `<commit-sha>`)
- **Build File** (`.github/workflows/publish-cli.yml`)
- **Public Ledger** (Sigstore Rekor log entry)

### Verify Cryptographic Signatures with `npm audit signatures`

Inside any project that installs `secureflow-cli` (with npm `>= 9.5.0`):

```bash
npm install --save-dev secureflow-cli
npm audit signatures
```

Expected output confirms both registry signatures and Sigstore provenance attestations for `secureflow-cli` and all dependencies:

```text
audited <N> packages in <time>
<N> packages have verified registry signatures
1 package has a verified attestation
```

If signature or attestation verification fails, `npm audit signatures` exits with a non-zero status and flags the unverified package.

### Inspect Raw SLSA Provenance & Commit Metadata

You can fetch and inspect the exact GitHub repository, workflow path, ref, and commit SHA from the npm attestation API (requires `curl` and `jq`):

```bash
VERSION=$(npm view secureflow-cli version)
curl -fsSL "https://registry.npmjs.org/-/npm/v1/attestations/secureflow-cli@${VERSION}" \
  | jq -r '
      .attestations[]
      | select(.predicateType == "https://slsa.dev/provenance/v1")
      | .bundle.dsseEnvelope.payload
      | @base64d
      | fromjson
      | {
          package: .subject[0].name,
          sha512: .subject[0].digest.sha512,
          repository: .predicate.buildDefinition.externalParameters.workflow.repository,
          workflow: .predicate.buildDefinition.externalParameters.workflow.path,
          ref: .predicate.buildDefinition.externalParameters.workflow.ref,
          commit: .predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit
        }
    '
```

Verify that:

- `repository` is `https://github.com/GauravKarakoti/SecureFlow`
- `workflow` is `.github/workflows/publish-cli.yml`
- `ref` starts with `refs/tags/` (for tagged releases)
- `commit` matches the expected Git tag commit in GitHub

---

## 2. Least-Privilege Release Workflow Architecture

CLI publishing in [`.github/workflows/publish-cli.yml`](https://github.com/GauravKarakoti/SecureFlow/blob/main/.github/workflows/publish-cli.yml) separates verification from credentialed publishing:

| Job           | Purpose                                                   | Environment   | Permissions                         |
| ------------- | --------------------------------------------------------- | ------------- | ----------------------------------- |
| `verify`      | Typecheck, unit tests, build, binary check, tarball audit | None          | `contents: read`                    |
| `publish-cli` | Final build & `npm publish --provenance`                  | `npm-publish` | `contents: read`, `id-token: write` |

Workflow-level `permissions: {}` disables default token scopes across the workflow. The `verify` job has zero access to OIDC minting (`id-token`) or npm publishing secrets.

---

## 3. Protection Against Unsigned Local Publishes

`packages/cli/package.json` enforces two layers of protection:

1. **`publishConfig.provenance: true` and `repository` binding**: Instructs `npm publish` to require OIDC provenance and verify `repository.url` matches `GauravKarakoti/SecureFlow`.
2. **`prepublishOnly` guard (`packages/cli/scripts/check-publish-provenance.mjs`)**:
   - **In GitHub Actions (`GITHUB_ACTIONS=true`)**: Verifies `ACTIONS_ID_TOKEN_REQUEST_URL` is present (`id-token: write`) and rejects any attempt to disable provenance (`--provenance=false`).
   - **On local workstations**: Blocks `npm publish` by default (`exit 1`) with instructions to publish via `.github/workflows/publish-cli.yml`.
   - **Emergency / test-registry override**: Requires both `SECUREFLOW_ALLOW_UNSIGNED_PUBLISH=1` and `--provenance=false`, printing an explicit `UNSIGNED LOCAL PUBLISH` warning so an unverified release can never happen silently.

```bash
# Default local publish is blocked:
npm publish --workspace=packages/cli
# ❌ Blocked unsigned local publish of secureflow-cli.

# Explicit emergency override (clearly marked unsigned, no provenance badge):
SECUREFLOW_ALLOW_UNSIGNED_PUBLISH=1 npm publish --workspace=packages/cli --provenance=false
```

---

## 4. Maintainer Setup Checklist (GitHub + npm)

To keep provenance active for new maintainers or forks:

1. Create a GitHub Deployment Environment named **`npm-publish`** under **Settings → Environments**.
2. Restrict `npm-publish` deployment branches/tags to release tags (`v*`, `cli-v*`, `cli-*`, `secureflow-cli@*`) or enable **Required reviewers** for manual `workflow_dispatch` runs.
3. Configure `NPM_TOKEN` (automation/granular access token for `secureflow-cli`) inside the `npm-publish` environment (or configure npm Trusted Publishing for `.github/workflows/publish-cli.yml` and environment `npm-publish`).
