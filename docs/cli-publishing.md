# Publishing the SecureFlow CLI (`npm`, Standalone Binaries & Homebrew)

SecureFlow distributes the CLI through three channels from a single release pipeline (`.github/workflows/publish-cli.yml`):

1. **npm registry (`secureflow-cli`)** — unchanged Node.js package with OIDC provenance.
2. **Standalone executables (Linux, macOS, Windows)** — zero-dependency Node.js Single Executable Application (SEA) archives attached to each GitHub Release with SHA-256 checksums (`SHA256SUMS.txt` and per-archive `.sha256` files).
3. **Homebrew Tap Formula (`Formula/secureflow.rb`)** — multi-architecture macOS & Linux formula updated from the release checksums.

---

## Supported Release Targets

| Target ID      | OS / Architecture   | Archive Asset Name                         | Checksum Asset                                    |
| :------------- | :------------------ | :----------------------------------------- | :------------------------------------------------ |
| `linux-x64`    | Linux x86_64        | `secureflow-<version>-linux-x64.tar.gz`    | `secureflow-<version>-linux-x64.tar.gz.sha256`    |
| `linux-arm64`  | Linux ARM64         | `secureflow-<version>-linux-arm64.tar.gz`  | `secureflow-<version>-linux-arm64.tar.gz.sha256`  |
| `darwin-arm64` | macOS Apple Silicon | `secureflow-<version>-darwin-arm64.tar.gz` | `secureflow-<version>-darwin-arm64.tar.gz.sha256` |
| `darwin-x64`   | macOS Intel x86_64  | `secureflow-<version>-darwin-x64.tar.gz`   | `secureflow-<version>-darwin-x64.tar.gz.sha256`   |
| `win32-x64`    | Windows x86_64      | `secureflow-<version>-win32-x64.zip`       | `secureflow-<version>-win32-x64.zip.sha256`       |

All release archives and `SHA256SUMS.txt` are published to the GitHub Release matching the triggering tag, alongside the generated `secureflow.rb` formula.

---

## Prerequisites & Repository Secrets

Configure these secrets and variables in **GitHub Settings → Secrets and variables → Actions** before cutting a release:

| Type     | Name                              | Required        | Purpose                                                                                                                                            |
| :------- | :-------------------------------- | :-------------- | :------------------------------------------------------------------------------------------------------------------------------------------------- |
| Secret   | `NPM_TOKEN` (or `NPM_AUTH_TOKEN`) | For npm publish | Access token for publishing `secureflow-cli` to `registry.npmjs.org`                                                                               |
| Secret   | `HOMEBREW_TAP_TOKEN`              | Optional        | Fine-grained PAT with `contents: write` on the tap repository; when omitted, `secureflow.rb` is still generated and attached to the GitHub Release |
| Variable | `HOMEBREW_TAP_REPO`               | Optional        | Tap repository in `<owner>/<repo>` format (defaults to `<github.repository_owner>/homebrew-tap`)                                                   |
| Built-in | `GITHUB_TOKEN`                    | Automatic       | Used with `contents: write` and `actions: read` to download build artifacts and create/update the GitHub Release                                   |

> **Homebrew Tap Repository Setup:** Create `<owner>/homebrew-tap` with a `Formula/` directory. Once `HOMEBREW_TAP_TOKEN` is set, tag releases automatically commit and push `Formula/secureflow.rb`.

---

## Automated Release Flow

### 1. Bump the CLI Version

Ensure `packages/cli/package.json` reflects the release version (via Changesets or manual version bump) and commit to `main`:

```bash
node -p "require('./packages/cli/package.json').version"
```

### 2. Trigger via Git Tag

Push one of the supported CLI release tags (recommended format `cli-v<version>`):

```bash
VERSION=$(node -p "require('./packages/cli/package.json').version")
git tag "cli-v${VERSION}"
git push origin "cli-v${VERSION}"
```

The workflow runs three stages:

1. **`publish-cli`** — runs `npm run cli:typecheck`, `npm run cli:test`, `npm run cli:build`, verifies `--help`, and publishes `secureflow-cli` to npm (`--access public --tag latest --provenance`).
2. **`build-binaries`** — builds native Node 22 SEA executables across `ubuntu-latest` (`linux-x64`), `ubuntu-24.04-arm` (`linux-arm64`), `macos-latest` (`darwin-arm64`), `macos-15-intel` (`darwin-x64`), and `windows-latest` (`win32-x64`), runs `<binary> --version` smoke tests on each binary, packages `.tar.gz`/`.zip` archives, and computes `.sha256` files.
3. **`release-binaries`** — downloads all platform archives, creates and verifies `SHA256SUMS.txt` (`sha256sum -c`), renders `secureflow.rb` via `scripts/generate-homebrew-formula.mjs`, uploads all assets to the GitHub Release, and updates the Homebrew tap repository if `HOMEBREW_TAP_TOKEN` is set.

### 3. Dry-Run Validation (`workflow_dispatch`)

Run **Actions → Publish CLI to NPM → Run workflow** with `dry_run: true` to test npm packaging (`npm publish --dry-run`), build all five standalone binaries, verify `SHA256SUMS.txt`, and generate `secureflow.rb` into the `cli-release-assets` workflow artifact without publishing to npm, creating a GitHub Release, or pushing to Homebrew.

---

## Building & Testing Locally

Build the standalone binary for your current host architecture using Node.js 22+:

```bash
# Bundle packages/cli and inject Node 22 SEA blob for the host target
node scripts/build-cli-binaries.mjs --out-dir dist/cli-binaries
```

Generate a Homebrew formula from a directory containing `SHA256SUMS.txt`:

```bash
node scripts/generate-homebrew-formula.mjs \
  --version 3.27.0 \
  --repo GauravKarakoti/SecureFlow \
  --tag cli-v3.27.0 \
  --sums dist/cli-binaries/SHA256SUMS.txt \
  --out dist/cli-binaries/secureflow.rb
```

---

## Verifying Released Binaries & Troubleshooting

Verify downloaded release archives against `SHA256SUMS.txt`:

```bash
# Linux / macOS
sha256sum -c SHA256SUMS.txt --ignore-missing
# macOS alternative if coreutils is not installed
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

Common release issues:

- **Homebrew formula SHA mismatch**: Check that `packages/cli/package.json` matches the release tag version cleanly and that the `release-binaries` job ran after all five `build-binaries` matrix legs completed.
- **Standalone scan fails looking for worker scripts**: Worker pools automatically fall back to in-process execution inside SEA bundles when `scanner-worker.js` is absent from disk; confirm `packages/cli/src/worker-pool.ts` preserves this fallback.
- **Version prints `0.0.0-dev`**: Ensure the binary was built with `scripts/build-cli-binaries.mjs` (which defines `__SECUREFLOW_CLI_VERSION__` at bundle time) or via `npm run cli:build`.
