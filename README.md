<div align="center">

# 🎭 [SecureFlow](https://www.secureflow.cv/)

## The Digital Heist Defense System — AI-Powered GitHub Pull Request Security Scanner

[![GitHub stars](https://img.shields.io/github/stars/GauravKarakoti/SecureFlow?style=for-the-badge&color=gold)](https://github.com/GauravKarakoti/SecureFlow/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/GauravKarakoti/SecureFlow?style=for-the-badge&color=blue)](https://github.com/GauravKarakoti/SecureFlow/network)
[![GitHub issues](https://img.shields.io/github/issues/GauravKarakoti/SecureFlow?style=for-the-badge&color=red)](https://github.com/GauravKarakoti/SecureFlow/issues)
[![GitHub license](https://img.shields.io/github/license/GauravKarakoti/SecureFlow?style=for-the-badge&color=green)](https://github.com/GauravKarakoti/SecureFlow/blob/main/LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=for-the-badge)](https://github.com/GauravKarakoti/SecureFlow/blob/main/CONTRIBUTING.md)
[![Made with Next.js](https://img.shields.io/badge/Made%20with-Next.js-000000?style=for-the-badge&logo=next.js)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-007ACC?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Prisma](https://img.shields.io/badge/Prisma-3982CE?style=for-the-badge&logo=Prisma&logoColor=white)](https://www.prisma.io/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-38B2AC?style=for-the-badge&logo=tailwind-css&logoColor=white)](https://tailwindcss.com/)
[![SecureFlow Status](https://secure-flow-six.vercel.app/api/badge/GauravKarakoti/SecureFlow)](https://secure-flow-six.vercel.app)

> _"In this heist, we're not stealing — we're protecting."_
> **SecureFlow automatically detects vulnerabilities, hardcoded secrets, and code flaws before they reach production.**

[![Nexus Spring of Code](https://www.nsoc.in/_next/image?url=%2Fnsoc-logo-dark.webp&w=96&q=75)](https://www.nsoc.in/)

Featured in Nexus Spring of Code

</div>

---

## 📋 Table of Contents

<details>
<summary><b>Click to expand</b></summary>

- [Security review for a student coding club](#security-review-for-a-student-coding-club)
- [🌟 The Crew's Abilities (Features)](#-the-crews-abilities-features)
- [⚡ GitHub Action (CI/CD Integration)](#-github-action-cicd-integration)
- [🧠 The Blueprint (How It Works)](#-the-blueprint-how-it-works)
- [🛠️ Tech Stack](#️-tech-stack)
- [🧾 AI Assistance & Third-Party Credits](#-ai-assistance--third-party-credits)
- [📁 Project Structure](#-project-structure)
- [🚀 Joining the Resistance (Getting Started)](#-joining-the-resistance-getting-started)
  - [GitHub Codespaces & Dev Container (Zero-Setup)](#github-codespaces--dev-container-zero-setup)
  - [Prerequisites](#prerequisites)
  - [1. Fork, Clone & Install Dependencies](#1-fork-clone--install-dependencies)
  - [2. Environment Variables (Mock Mode vs. Full Setup)](#2-environment-variables-mock-mode-vs-full-setup)
  - [3. GitHub App & OAuth Setup](#3-github-app--oauth-setup)
  - [4. Database & Redis Setup](#4-database--redis-setup)
  - [5. Run & Verify the App](#5-run--verify-the-app)
- [🐳 Docker Setup](#-docker-setup)
- [🧩 Integrations Setup (CLI, IDE MCP & Atlassian Forge)](#-integrations-setup-cli-ide-mcp--atlassian-forge)
  - [1. SecureFlow CLI & Pre-Commit Hooks](#1-secureflow-cli--pre-commit-hooks)
  - [2. Threat Intelligence MCP Server (Cursor / Claude Desktop / Windsurf)](#2-threat-intelligence-mcp-server-cursor--claude-desktop--windsurf)
  - [3. Atlassian Forge App (Jira, Confluence, Rovo & Teamwork Graph)](#3-atlassian-forge-app-jira-confluence-rovo--teamwork-graph)
- [🧪 Testing & Verification From Scratch](#-testing--verification-from-scratch)
- [🔑 Environment Variables Reference](#-environment-variables-reference)
- [📝 Available Scripts](#-available-scripts)
- [🔒 Defense Strategy (Security Policies)](#-defense-strategy-security-policies)
- [📊 Architecture](#-architecture)
- [📖 Technical Documentation](#-technical-documentation)
- [🤝 Contributing & Difficulty Labels](#-contributing)
- [❓ FAQ](#-faq)
- [📄 License](#-license)

</details>

---

SecureFlow reviews changes to GitHub pull requests before merge. Its GitHub App receives webhook events, runs deterministic security checks and AI-assisted analysis, and reports findings on the pull request and in the Mission Control dashboard. See the [architecture guide](./docs/ARCHITECTURE.md) for the scan pipeline.

Think of every Pull Request as a member of the crew trying to get into **The Vault** (your codebase). The Professor checks their credentials at the door — no leaked keys, no sloppy code, no breaches on his watch.

[Forge Site - Expires 25 Feb, 2027](https://one-atlas-kizk.atlassian.net)

## Security review for a student coding club

**Who it's for:** Consider Maya, a student maintainer who reviews classmates' pull requests for a college coding club's website. She knows the codebase but isn't a security specialist. When she requests a change, she wants to point the author to the risky line and explain why it matters.

**Core problem:** A contribution that makes the website work as intended can still introduce a hardcoded API key. Maya needs to catch that mistake before merging and verify that the author's revision no longer includes the key.

With the SecureFlow GitHub App installed on the club's repository, the review works as follows:

1. A club member opens a pull request. SecureFlow scans the changes and posts its report on the pull request.
2. Maya reads the finding, checks the flagged line against the diff, and asks the author to remove the hardcoded key. If the key is real, the club also revokes or rotates it; removing it from the diff does not make it safe to reuse.
3. The author updates the pull request. SecureFlow scans the revised changes and reports a check result for the new commit.
4. Maya checks the updated diff and scan result before deciding whether to merge.

## 🌟 The Crew's Abilities (Features)

### 🤖 AI-Powered Detection

Pattern-based checks flag known secret formats and risky configuration. Model-assisted analysis adds findings, explanations, and suggested fixes for reviewers to evaluate; Groq is the default hosted provider.

### ⚡ Real-time Scanning

Automatically scans every opened or updated Pull Request as soon as it's created — The Professor never sleeps.

### 🛡️ Smart Remediation

Generates precise explanations and concrete code fixes for each security finding.

### 📊 Mission Control Dashboard

View all your repositories, PRs, findings, and audit logs in one unified command center. Includes a keyboard-accessible **Command Palette** (`Ctrl+K` or `⌘K`) for rapid navigation and quick actions across sections.

### 💬 GitHub PR Comments

Posts detailed security reports directly on your PRs with collapsible remediation blocks.

### ✅ GitHub Check Runs

Sets Pass/Review Required/Blocked status on PR commits for clear CI/CD integration.

### 🎯 Custom Policies & Project Rules

Create, toggle, and manage security policies per user or organization through the dashboard. Teams can also configure project-specific regex rules in `.secureflow.json` (with ReDoS backtracking protection) to catch internal tokens and banned APIs.

### 🚫 Smart Exclusions

Intelligently ignores non-executable files and mock placeholders to reduce noise.

### 🛡️ Finding Triage & Dismissal

Maintainers can dismiss findings directly from the dashboard:

- **Status & Reason**: Triage findings as `DISMISSED` with a required reason category (`False positive`, `Accepted risk`, or `Won't fix`) and an optional explanation note.
- **Stable Fingerprints**: Findings generate deterministic SHA-256 fingerprints (`repositoryId + fileLocation + type + codeSnippet`) so dismissals reliably persist across commits and subsequent scans.
- **Scan-time Suppression**: Dismissed findings are automatically suppressed during PR scans—they do not block pull requests or inflate open finding tallies, and are reported as previously dismissed in PR scan summaries.
- **Audit Trail & Reversal**: Every dismissal and reopening action is logged in the Vault Audit Log with actor identity, timestamp, and notes. Reopening restores findings to `OPEN` status instantly.
- **Current PR Verdict**: Triage refreshes the latest saved scan and its existing GitHub check when that scan matches the PR's current commit. Older scans without a recorded commit, or PRs with a newer unscanned commit, need a fresh scan before the verdict changes. The dashboard shows this pending state after saving.

---

## ⚡ GitHub Action (CI/CD Integration)

Teams that cannot install the GitHub App—or want scans directly inside their own CI—can use SecureFlow's composite GitHub Action (`action.yml`). It installs the pinned `secureflow-cli` release, scans the PR diff on `pull_request` events (or specified paths), writes a GitHub Job Summary, and enforces quality-gate thresholds.

### Copy-Paste Minimal Workflow

> Looking for **monorepo**, **matrix builds**, **caching**, **fail-on-severity**, or **fork PR** setups? Browse the **[CI Examples Gallery](./docs/ci-examples/index.md)** for ready-to-use workflows with pinned action SHAs and least-privilege permissions.

Add this file as `.github/workflows/security.yml` using a pinned tag or commit SHA:

```yaml
name: Security Scan
on: [push, pull_request]
permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
      - uses: GauravKarakoti/SecureFlow@v3
        with:
          api-url: "https://your-secureflow-instance.example.com"
          api-key: ${{ secrets.SECUREFLOW_API_KEY }}
          fail-on-severity: "high"
          paths-ignore: "tests/,fixtures/,**/*.test.ts"
```

### Advanced Workflow with Inputs & Outputs

```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
      security-events: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0

      - name: Run SecureFlow Security Scan
        id: secureflow
        uses: GauravKarakoti/SecureFlow@v3
        with:
          api-url: ${{ vars.SECUREFLOW_API_URL }}
          api-key: ${{ secrets.SECUREFLOW_API_KEY }}
          fail-on-severity: "high"
          paths-ignore: "docs/,**/*.md"
          severity: "low"
          comment-on-pr: "true"
          format: "sarif"
          output: "results.sarif"
          github-token: ${{ secrets.GITHUB_TOKEN }}

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.secureflow.outputs.sarif-file }}

      - name: Inspect Findings
        if: always()
        run: |
          echo "Findings count: ${{ steps.secureflow.outputs.findings-count }}"
          echo "Highest severity: ${{ steps.secureflow.outputs.highest-severity }}"
```

### Action Inputs Reference

| Input              | Description                                                                             | Required | Default                    |
| ------------------ | --------------------------------------------------------------------------------------- | -------- | -------------------------- |
| `api-url`          | SecureFlow API base URL for hosted AI analysis (runs local deterministic scan if unset) | No       | `""`                       |
| `api-key`          | SecureFlow API key from GitHub secrets (`::add-mask::` applied; never printed in logs)  | No       | `""`                       |
| `fail-on-severity` | Minimum severity to fail the workflow (`critical`, `high`, `medium`, `low`, `none`)     | No       | `""` (uses `high`)         |
| `paths-ignore`     | Comma- or newline-separated glob/path patterns to exclude from scanning                 | No       | `""`                       |
| `paths`            | Directory path or file pattern to scan                                                  | No       | `.`                        |
| `scan-pr-diff`     | On `pull_request` with `paths: "."`, scan only the PR diff vs base ref when available   | No       | `true`                     |
| `cli-version`      | Pinned `secureflow-cli` npm version used outside the repository                         | No       | `3.23.0`                   |
| `severity`         | Minimum severity to report (`critical`, `high`, `medium`, `low`, `info`)                | No       | `low`                      |
| `fail-threshold`   | Deprecated alias for `fail-on-severity`                                                 | No       | `high`                     |
| `comment-on-pr`    | Post an automated summary comment with scan time & commit SHA on PRs                    | No       | `true`                     |
| `github-token`     | GitHub token for posting comments and querying pull requests                            | No       | `${{ github.token }}`      |
| `format`           | Output report format (`sarif`, `text`, `json`, `markdown`, `html`)                      | No       | `sarif`                    |
| `output`           | Destination output file path                                                            | No       | `secureflow-results.sarif` |

### Action Outputs Reference

| Output             | Description                                                | Example                    |
| ------------------ | ---------------------------------------------------------- | -------------------------- |
| `findings-count`   | Total number of security findings detected                 | `3`                        |
| `highest-severity` | Highest severity level among all detected findings         | `HIGH`                     |
| `total-findings`   | Alias for `findings-count`                                 | `3`                        |
| `has-findings`     | Boolean flag indicating whether any findings were detected | `true`                     |
| `sarif-file`       | File path to the generated SARIF report file               | `secureflow-results.sarif` |

### Action Release & Tagging Process

1. Update the pinned CLI version (`cli-version` default in `action.yml` and `DEFAULT_CLI_VERSION` in `scripts/action-runner.js`) to match the released `secureflow-cli` version in `packages/cli/package.json`.
2. Ensure `.github/workflows/action-test.yml` and `npx vitest run scripts/action-runner.test.ts` pass on `main`.
3. Create and push an immutable semantic version tag (e.g. `git tag -a v3.23.0 -m "Release v3.23.0" && git push origin v3.23.0`), then update the moving major tag (`git tag -f v3 v3.23.0 && git push -f origin v3`) and publish a GitHub Release so consumers pinning `@v3` or `@v3.23.0` stay protected from breaking changes.

### GitHub Code Scanning & SARIF 2.1.0 Export

SecureFlow serializes findings to **SARIF 2.1.0** (`https://json.schemastore.org/sarif-2.1.0.json`) for native alert tracking in GitHub's **Security → Code scanning alerts** tab:

- **Severity Mapping**: `CRITICAL` and `HIGH` map to `error`, `MEDIUM` maps to `warning`, and `LOW` / `INFO` map to `note` alongside numeric `security-severity` scores.
- **Stable Fingerprints & Redaction**: Every finding includes stable `partialFingerprints` so re-scanning unchanged code does not duplicate alerts, and secrets in messages and `region.snippet.text` are automatically masked before serialization.
- **Pull Request Automatic Upload**: Grant the GitHub App `Code scanning alerts: Read and write` (`security_events: write`) and enable **Publish findings to GitHub Code Scanning** for the repository in `/dashboard/settings`.
- **CLI Export**: Export SARIF 2.1.0 from any local or CI scan using:
  ```bash
  npx secureflow scan --format sarif -o results.sarif
  ```

---

## 🧠 The Blueprint (How It Works)

```
Developer opens or updates a Pull Request
              ↓
GitHub sends a webhook event to SecureFlow
              ↓
Octokit extracts the code diff (added/modified lines only)
              ↓
ArmorIQScanner sends the diff to Groq LLM with active policy context
              ↓
LLM returns structured findings (type, severity, file, snippet)
              ↓
For each finding → The Professor generates explanation + remediation steps
              ↓
Findings saved to PostgreSQL via Prisma — the Vault Logs
              ↓
Results posted as a GitHub PR comment + commit check status
              ↓
Everything visible on the SecureFlow Mission Control Dashboard
```

### What Gets Detected

| Category                    | Examples                                              |
| --------------------------- | ----------------------------------------------------- |
| 🔑 **Hardcoded Secrets**    | API keys, passwords, tokens committed in code         |
| 📤 **Contextual Leaks**     | `console.log(process.env)`, logging sensitive objects |
| ⚙️ **Misconfigurations**    | Wildcard CORS, disabled auth, insecure headers        |
| 🧱 **Code Vulnerabilities** | SQL injection patterns, unsafe deserialization        |
| ☁️ **IaC Issues**           | Public S3 buckets, root container execution           |

---

## 🔐 Deterministic Secret Pre-Screen

Before a PR diff is sent to the LLM, SecureFlow runs a rule-based secret scan
(`src/lib/armor/secret-detector.ts`) over the added lines only.

- **Detects:** AWS access key IDs, GitHub tokens, Slack tokens, PEM private key
  headers, and high-entropy values assigned to secret-named variables
  (`password`, `secret`, `token`, `apiKey`).
- **Severity:** every deterministic secret finding is `CRITICAL`.
- **No false alarms on samples:** values labelled `EXAMPLE` / `changeme`, env
  lookups, and low-entropy values are not flagged.
- **Masked everywhere:** stored findings, PR comments and dashboards only show a
  masked form of the value. The raw secret is never persisted or posted, and it
  is not part of the request sent to Groq.
- **Merge and de-duplicate:** if the LLM reports the same file and line as a
  deterministic finding, only one finding is shown (the deterministic one wins).
- **Graceful degradation:** if the LLM call fails or times out, the deterministic
  findings are still saved and reported.

Run its tests:

    npx vitest run src/lib/armor/secret-detector.test.ts src/lib/armor/secret-detector.prescreen.test.ts src/lib/armor/secret-detector.llm-payload.test.ts

---

## 🛠️ Tech Stack

| Layer                  | Technology                                                                                                           |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------- |
| **Framework**          | [Next.js 16](https://nextjs.org/) - App Router + Turbopack                                                           |
| **Database**           | PostgreSQL + [Prisma ORM](https://www.prisma.io/)                                                                    |
| **Authentication**     | [NextAuth.js v5](https://authjs.dev/) with GitHub OAuth                                                              |
| **AI / LLM**           | [Groq SDK](https://groq.com/) (`openai/gpt-oss-20b`) + [Genkit](https://firebase.google.com/docs/genkit)             |
| **GitHub Integration** | [Octokit](https://github.com/octokit/octokit.js)                                                                     |
| **UI**                 | [Tailwind CSS](https://tailwindcss.com/) + [Radix UI](https://www.radix-ui.com/) + [Recharts](https://recharts.org/) |

## 🧾 AI Assistance & Third-Party Credits

Development assistance from AI tools is recorded in [`docs/ai-usage.md`](docs/ai-usage.md).
Contributors disclose AI tools and tasks in their pull requests and update that log for
merged AI-assisted changes. Authors remain responsible for reviewing and understanding
submitted code.

SecureFlow integrates with these external services and data sources:

| Service / source                                                                                             | Use                                                                         |
| ------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------- |
| [GitHub Apps, REST API, and Webhooks](https://docs.github.com/en/apps)                                       | Repository access, pull request events, checks, and scan results            |
| [Groq API](https://console.groq.com/docs/overview)                                                           | Hosted inference for the configured model (`openai/gpt-oss-20b` by default) |
| [OSV.dev](https://osv.dev/)                                                                                  | Live vulnerability advisory lookups for dependency scanning                 |
| [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Threat intelligence used by the CLI                                         |
| [ElevenLabs API](https://elevenlabs.io/docs)                                                                 | Optional voice debrief generation when configured                           |

The primary open-source libraries are credited in the [tech stack](#-tech-stack).
[`package.json`](package.json) and [`package-lock.json`](package-lock.json) identify the
direct and transitive npm dependencies; each package retains its own license and notices.
No third-party training dataset is bundled by this repository. When adding a dataset or
new external service, document its source, license or terms, and how it is used here.

---

## 📁 Project Structure

```
SecureFlow/
├── docs/                            # VitePress docs site (setup, API, threat model, QNX codelab)
│   ├── api.md                       # API route endpoints and specifications
│   ├── blueprint.md                 # Brand, style guidelines, and terminology dictionary
│   ├── mcp-server.md                # Threat Intelligence MCP server guide
│   ├── runbook.md                   # Operations runbook for diagnosing failed scans and outages
│   ├── setup.md                     # Credential guide & offline CI workflow matrix
│   └── security/
│       └── prompt-injection.md      # Defenses for LLM prompt injections
│
├── forge/
│   └── SecureFlow/                  # Atlassian Forge app (Rovo Agent, Teamwork Graph, MCP, UI Kit)
│       ├── manifest.yml             # Forge modules (rovo:agent, rovo:mcp, webtrigger, Jira/Confluence panels)
│       ├── package.json             # Forge workspace dependencies & deploy/lint scripts
│       └── src/
│           ├── index.js             # Action handlers, panel resolver, connector lifecycle & HTTP MCP
│           ├── teamwork-graph.js    # Teamwork Graph queries & setObjects ingestion
│           ├── context-analyzer.js  # Release readiness & contextual risk analyzer
│           ├── secureflow-client.js # SecureFlow /api/findings client & KVS config
│           └── frontend/            # UI Kit views (Jira issue panel & Confluence byline)
│
├── packages/
│   ├── cli/                         # `secureflow` CLI, pre-commit hooks, SARIF & stdio MCP server
│   └── api-client/                  # `@secureflow/api-client` typed client generated from openapi.yaml
│
├── prisma/
│   ├── migrations/                  # Database migration history
│   ├── schema.prisma                # Database schema (User, Repo, PR, Finding, etc.)
│   └── seed.ts                      # Seeds default security policy templates
│
├── src/
│   ├── ai/
│   │   └── flows/                   # Genkit AI flows & prompt-injection guards
│   ├── app/
│   │   ├── api/                     # Auth, findings, tokens, health, and GitHub webhook routes
│   │   ├── dashboard/               # Mission Control dashboard pages (findings, policies, settings)
│   │   ├── login/                   # Sign-in page (GitHub OAuth + optional mock auth)
│   │   └── setup/                   # Onboarding checklist & GitHub App connection page
│   ├── components/                  # Radix UI + shadcn dashboard components
│   └── lib/                         # ArmorIQScanner, deterministic rules, queues, Prisma, auth
│
├── tests/                           # Root integration, contract, and Forge tests
└── e2e/                             # Playwright browser & webhook E2E specs
```

---

## 🚀 Joining the Resistance (Getting Started)

### GitHub Codespaces & Dev Container (Zero-Setup)

The fastest way to run SecureFlow without installing Node.js, PostgreSQL, or Redis locally is the repository's `.devcontainer` setup (`mcr.microsoft.com/devcontainers/javascript-node:1-22-bookworm` + `postgres:16-alpine` + `redis:7-alpine`):

1. **GitHub Codespaces**: Click **Code -> Codespaces -> Create codespace on main** (or [Open in GitHub Codespaces](https://codespaces.new/GauravKarakoti/SecureFlow)).
2. **VS Code locally**: Install the [Dev Containers](https://marketplace.visualstudio.com/items?itemName=ms-vscode-remote.remote-containers) extension, open the repo, and run **Dev Containers: Reopen in Container**.

What happens automatically during setup (`.devcontainer/post-create.sh` and `.devcontainer/start-dev.sh`):

- **Safe `.env` defaults without real secrets**: Copies `.env.example` to `.env`, wires `DATABASE_URL`, `DATABASE_POOL_URL`, and `REDIS_URL` to the bundled `db` and `redis` services, removes unused empty URL overrides, and enables `NEXT_PUBLIC_MOCK_AUTH=true`, `ALLOW_MOCK_AUTH=true`, and `MOCK_LLM=true` so everything boots cleanly with placeholder credentials.
- **Dependencies & CLI package**: Installs all root and workspace packages (`npm ci --legacy-peer-deps`), ensures `packages/cli` dependencies are installed, and builds `packages/cli` (`npm run cli:build`).
- **Database migrations**: Generates the Prisma client and runs `npx prisma migrate deploy` once PostgreSQL is healthy.
- **Auto-started dev server & port forwarding**: Starts `npm run dev` on port `9002` (logs at `/tmp/secureflow-dev.log`) and forwards ports `9002` (Web Dashboard preview), `5432` (PostgreSQL), and `6379` (Redis).

> Want to test real GitHub webhooks or live LLM inference inside the devcontainer later? Replace the placeholder keys in `.env` and set `NEXT_PUBLIC_MOCK_AUTH="false"`, `ALLOW_MOCK_AUTH="false"`, and `MOCK_LLM="false"`, then restart the server (`npm run dev`).

### Prerequisites

Make sure you have the following installed depending on which components you want to run:

- **[Node.js 22 LTS or 24 LTS](https://nodejs.org/)** (`>=22.0.0`, supported LTS releases: **22 LTS**, **24 LTS** — enforced via `.nvmrc`, `engines.node` in root `package.json` & `packages/cli/package.json`, CI matrix, and `npm run verify:node-versions`; monorepo workspaces use a single root `package-lock.json`)
- **Database** (choose one):
  - **Quickstart UI / Test Mode**: No database needed (use the mock database and login flags in Option A)
  - **Local Docker Stack**: [Docker Desktop](https://www.docker.com/) (provisions PostgreSQL 16 and Redis 7 automatically)
  - **Managed or Native PostgreSQL**: Local [PostgreSQL](https://www.postgresql.org/) or cloud DB ([Neon](https://neon.tech) / [Supabase](https://supabase.com))
- **[Groq API Key](https://console.groq.com/)** _(free tier available — optional when testing offline or using local Ollama/vLLM via `AI_PROVIDER=ollama`)_
- **GitHub Account** _(only needed when registering a live GitHub App for PR webhooks & OAuth login)_
- **Optional Integrations**:
  - **[Atlassian Forge CLI](https://developer.atlassian.com/platform/forge/getting-started/)** (`npm install -g @forge/cli`) for deploying `forge/SecureFlow` to Jira, Confluence, and Rovo
  - **[ngrok](https://ngrok.com/)** for forwarding live GitHub webhooks to `http://localhost:9002`

---

### 1. Fork, Clone & Install Dependencies

Fork the repository on GitHub first (or clone upstream directly), then install all workspace dependencies from the repository root:

```bash
git clone https://github.com/YOUR_USERNAME/SecureFlow.git
cd SecureFlow
npm ci --legacy-peer-deps
```

> The CI install command uses the checked-in lockfile, installs packages across all npm workspaces (`packages/cli`, `packages/api-client`, `forge/SecureFlow`) and runs `postinstall` (`npm run db:gen && npm run client:generate`) automatically so Prisma Client and `@secureflow/api-client` are ready immediately.

---

### 2. Environment Variables (Mock Mode vs. Full Setup)

Copy the sample environment file:

```bash
cp .env.example .env
```

For GitHub.com, remove the example enterprise overrides (`GITHUB_API_URL` and `GITHUB_WEB_URL`). Remove unused empty `REDIS_URL=` and `UPSTASH_REDIS_REST_URL=` lines: the environment validator expects valid URLs when these variables are present.

Generate a random NextAuth session secret and paste it into `AUTH_SECRET` in `.env`:

```bash
openssl rand -base64 32
```

#### Option A — Zero-Credential Quickstart (UI, CLI & Offline Tests)

If you want to run the dashboard UI locally or explore views without setting up PostgreSQL, Groq, or GitHub OAuth yet, enable mock mode in `.env` (and keep `AUTH_URL` / `NEXT_PUBLIC_APP_URL` set to `http://localhost:9002`):

```env
DATABASE_URL="postgresql://postgres:postgres@localhost:5432/secureflow"
DATABASE_POOL_URL="postgresql://postgres:postgres@localhost:5432/secureflow"
GROQ_API_KEY="local-dev-placeholder"
GITHUB_APP_ID="1"
GITHUB_WEBHOOK_SECRET="local-dev-webhook-secret"
GITHUB_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\nLOCAL_DEV_PLACEHOLDER\n-----END RSA PRIVATE KEY-----"
GITHUB_APP_URL="https://github.com/apps/secureflow-local"
GITHUB_CLIENT_ID="local-dev-client-id"
GITHUB_CLIENT_SECRET="local-dev-client-secret"
AUTH_SECRET="replace-with-32-byte-openssl-secret"
AUTH_URL="http://localhost:9002"
NEXT_PUBLIC_APP_URL="http://localhost:9002"
NEXT_PUBLIC_MOCK_AUTH=true
ALLOW_MOCK_AUTH=true
NEXT_PUBLIC_MOCK_DB=true
```

The login flags supply a test session; the database flag selects in-memory fixtures. Keep these flags local. Skip Steps 3 and 4 and the worker: run `npm run dev`, open [the login page](http://localhost:9002/login), use mock login, and inspect a sample finding at `/dashboard/findings`. This does not scan a real PR.

#### Option B — Full Live Setup (Real GitHub App, DB & LLM Scans)

Replace the placeholders above with real credentials by following Steps 3–4 below and turning off all three mock flags. For the default AI provider, create a key in the [Groq console](https://console.groq.com/) and set `GROQ_API_KEY`. For alternative inference backends see [local inference](./docs/local-inference.md); the current server validator still requires a nonempty `GROQ_API_KEY` field. See [Environment Variables Reference](#-environment-variables-reference) and [Local Development Setup Guide](./docs/setup.md) for every variable.

---

### 3. GitHub App & OAuth Setup

Required only when connecting real GitHub repositories and live PR webhook scanning (skip if using Option A Mock Mode):

1. Go to **GitHub → Settings → Developer Settings → GitHub Apps → New GitHub App**.
2. Fill in the following:
   - **Homepage URL**: `http://localhost:9002`
   - **Callback URL**: `http://localhost:9002/api/auth/callback/github`
   - **Webhook URL**: Your public URL + `/api/webhooks/github` (for local dev run `ngrok http 9002` and use the HTTPS URL)
   - **Webhook Secret**: Generate with `openssl rand -hex 20` → copy to `GITHUB_WEBHOOK_SECRET` in `.env`
3. Set these **Repository Permissions**:
   - **Contents**: `Read`
   - **Pull requests**: `Read & Write`
   - **Checks**: `Read & Write`
   - **Code scanning alerts** _(optional, for SARIF upload to Security tab)_: `Read & Write`
4. Subscribe to these **Webhook Events**:
   - `Pull request`, `Installation`, `Installation repositories`, `Check run`, `Check suite`, `Merge group` _(optional, for merge queues)_
5. After creating the app:
   - Copy **App ID** → `GITHUB_APP_ID` and public app URL → `GITHUB_APP_URL`
   - Scroll to **Private Keys → Generate a private key**, download `.pem`, and format single-line newlines into `GITHUB_PRIVATE_KEY` (`awk 'NF {sub(/\r/, ""); printf "%s\\n",$0;}' your-app.pem`)
   - Under **OAuth Credentials**, copy **Client ID** → `GITHUB_CLIENT_ID` and generate a **Client Secret** → `GITHUB_CLIENT_SECRET`

---

### 4. Database & Redis Setup

**Option A — PostgreSQL and Redis with Docker (Recommended for Local Dev):**

```bash
docker compose up -d db
docker run --rm -d --name secureflow-dev-redis -p 127.0.0.1:6379:6379 redis:7-alpine
```

Compose publishes PostgreSQL on port 5432 but does not publish Redis to the host. The second command runs Redis on loopback for the host-run app and worker; skip it if you already have a reachable Redis instance. Match your local `.env` to those services:

```env
DATABASE_URL="postgresql://secureflow:secureflow@localhost:5432/secureflow"
DATABASE_POOL_URL="postgresql://secureflow:secureflow@localhost:5432/secureflow"
REDIS_URL="redis://localhost:6379"
```

**Option B — Native Local PostgreSQL:**

```sql
-- In psql or pgAdmin:
CREATE DATABASE secureflow;
```

```env
DATABASE_URL="postgresql://postgres:yourpassword@localhost:5432/secureflow"
DATABASE_POOL_URL="postgresql://postgres:yourpassword@localhost:5432/secureflow"
```

For native PostgreSQL, also set `REDIS_URL` to a reachable Redis instance for queued scans. For hosted databases, see the [setup guide](./docs/setup.md); for production, see [deployment](./docs/deployment.md). Set both database URLs to the same local development database: [Prisma CLI configuration](./prisma.config.ts) prefers `DATABASE_POOL_URL` when set.

**Apply database schema and seed default security policies:**

```bash
npm run db:migrate  # Apply migrations to the local development database
npm run db:seed     # Seed default security policy templates
```

---

### 5. Run & Verify the App

Start the Next.js development server:

```bash
npm run dev
```

_(If running queued webhook scans with Redis/BullMQ, start the background worker in a second terminal:)_

```bash
npm run worker
```

Open **[http://localhost:9002](http://localhost:9002)** in your browser:

1. Verify backend health at **[http://localhost:9002/api/health](http://localhost:9002/api/health)**.
2. Sign in on `/login` (with **GitHub OAuth**, or one-click **Mock Login** when Mock Mode is enabled).
3. Complete the onboarding checklist on `/dashboard` / `/setup`: connect your GitHub App installation, verify a signed test webhook ping, enable policies under `/dashboard/policies`, and open or update a pull request in the installed repository. Read the SecureFlow check and PR comment on GitHub, then inspect the result under `/dashboard/findings`. If no comment appears or GitHub deliveries return `401`/`403`, see the [Troubleshooting Guide](./docs/troubleshooting.md).

**Optional — Genkit AI dev inspector** (for debugging AI explanation flows):

```bash
npm run genkit:dev
```

---

## 🐳 Docker Setup

1. Copy `.env.example` to `.env` and fill in values (note: `DATABASE_URL` and `REDIS_URL` are preconfigured by Compose, and `.env` is optional for clean-checkout starts)
2. `docker compose up --build`
3. App runs at [http://localhost:9002](http://localhost:9002)

### Self-Hosting Defaults (`docker-compose.yml`)

- **Restart Policy**: `db`, `redis`, and `app` use `restart: unless-stopped` to recover automatically after host reboots or crashes (`migrate` uses `restart: "no"` as a one-shot job).
- **Redis Persistence**: `redis` runs with `--appendonly yes --appendfsync everysec` and mounts the `redis_data` volume at `/data` with `--maxmemory-policy noeviction` so queued BullMQ jobs survive container restarts.
- **Overridable Memory Limits**: Defaults can be tuned via environment variables without editing `docker-compose.yml`:
  - `APP_MEMORY_LIMIT` (default `1g`)
  - `DB_MEMORY_LIMIT` (default `512m`)
  - `MIGRATE_MEMORY_LIMIT` (default `512m`)
  - `REDIS_MEMORY_LIMIT` (default `256m`)
  - `REDIS_MAXMEMORY` (default `192mb`, sized below `REDIS_MEMORY_LIMIT` for AOF rewrite headroom)

### Container Security & Non-Root Execution

SecureFlow's Docker image uses a secure multi-stage build running as an unprivileged user:

- **Non-root execution**: The final runtime container creates and runs under the unprivileged `nextjs` user (`UID 1001`, `GID 1001`), ensuring processes never run as `root` (id verifies non-zero UID).
- **Multi-stage isolation**: Build tools and dev dependencies are discarded; only the Next.js standalone bundle, public assets, and production client artifacts are included.
- **Built-in HEALTHCHECK**: Container liveness is continuously monitored via a native `HEALTHCHECK` directive.
- **Database migrations**: Managed cleanly via dedicated one-shot migrator or Kubernetes hooks with non-root privileges.

### 🔐 Container Image Signing & Supply Chain Verification

All official SecureFlow container images (`ghcr.io/gauravkarakoti/secureflow`) are cryptographically signed with **Sigstore Cosign** via GitHub OIDC, and published with attached **CycloneDX SBOM** and **SLSA Build Provenance** attestations.

#### 1. Verify Image Signature:

```bash
cosign verify \
  --certificate-identity-regexp "^https://github\.com/GauravKarakoti/SecureFlow/\.github/workflows/docker-publish\.yml@refs/tags/v.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/gauravkarakoti/secureflow:latest
```

#### 2. Verify CycloneDX SBOM Attestation:

```bash
cosign verify-attestation \
  --type cyclonedx \
  --certificate-identity-regexp "^https://github\.com/GauravKarakoti/SecureFlow/\.github/workflows/docker-publish\.yml@refs/tags/v.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/gauravkarakoti/secureflow:latest
```

#### 3. Verify SLSA Build Provenance:

```bash
gh attestation verify oci://ghcr.io/gauravkarakoti/secureflow:latest \
  --repo GauravKarakoti/SecureFlow
```

For detailed provenance extraction and Kubernetes admission controller (Kyverno) policies, see the **[Container Image Verification Guide](./docs/deployment.md#8-container-image-verification--supply-chain-security-cosign--slsa-provenance-1926)**.

### Upgrading SecureFlow

When upgrading between releases, follow our step-by-step checklist covering database backups, migration execution, health validation, and rollback procedures in the **[Safe Upgrade Guide](./docs/upgrade.md)**.

---

## 🧩 Integrations Setup (CLI, IDE MCP & Atlassian Forge)

### 1. SecureFlow CLI & Pre-Commit Hooks

Install the standalone CLI via Homebrew, prebuilt binaries, or npm — or build it from workspace source:

#### Option A: Homebrew (macOS & Linux — no Node.js required)

```bash
brew install GauravKarakoti/tap/secureflow
secureflow --version
```

#### Option B: Standalone Prebuilt Binaries (Linux, macOS & Windows)

Download the archive and checksums for your platform from the [GitHub Releases](https://github.com/GauravKarakoti/SecureFlow/releases) page and verify before installing:

```bash
# Example (Linux x86_64) — adjust version/target for linux-arm64, darwin-arm64, darwin-x64, or win32-x64 (.zip)
VERSION="3.27.0"
curl -fsSLO "https://github.com/GauravKarakoti/SecureFlow/releases/download/cli-v${VERSION}/secureflow-${VERSION}-linux-x64.tar.gz"
curl -fsSLO "https://github.com/GauravKarakoti/SecureFlow/releases/download/cli-v${VERSION}/SHA256SUMS.txt"
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf "secureflow-${VERSION}-linux-x64.tar.gz"
sudo install -m 0755 secureflow /usr/local/bin/secureflow
secureflow --version
```

#### Option C: npm or Workspace Source Build

```bash
# Install globally from npm (unchanged Node.js package)
npm install -g secureflow-cli
secureflow --version

# Or build the CLI binary locally from packages/cli/
npm run cli:build

# Verify installation & available commands
npx secureflow --help

# Validate .secureflow.json and .secureflowignore schemas
npx secureflow validate
```

To get IDE autocomplete and typo checking when editing `.secureflow.json`, include `"$schema": "https://secure-flow-six.vercel.app/schema.json"` or configure VS Code `json.schemas` — see [Editor Autocomplete & Schema Validation](./docs/gate-configuration.md#editor-autocomplete--schema-validation).

# Initialize hooks and config in a target repo (non-interactive)

```bash
npx secureflow --init --husky

# Run an offline local scan or export SARIF
npx secureflow scan --local --fail-on high
npx secureflow scan --local --format sarif -o results.sarif
```

To verify local environment health (`.env`, database/Redis connectivity, and GitHub App settings):

```bash
npx secureflow doctor
```

#### Verify `secureflow-cli` NPM Provenance

Official `secureflow-cli` packages on npm are published with **SLSA provenance attestations** via GitHub Actions OIDC (`id-token: write`). Verify package signatures and trace releases back to their source commit and workflow with:

```bash
npm audit signatures
```

See **[CLI Package Provenance & Verification](./docs/cli-provenance.md)** for raw Rekor/SLSA inspection commands and release policy details.

> **Maintainers:** See the [CLI Publishing & Release Guide](./docs/cli-publishing.md) for npm, standalone binary, checksum, and Homebrew tap release workflows.

### 2. Threat Intelligence MCP Server (Cursor / Claude Desktop / Windsurf)

SecureFlow ships a stdio **Model Context Protocol (MCP)** server inside `packages/cli/` (`npx secureflow mcp`) for scanning caller-supplied code (`scan_content`), inspecting bundled CWE/CVE threat intelligence, and verifying remediation proofs. Build the CLI first (`npm run cli:build`), then register it in your IDE MCP configuration (e.g. `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "secureflow": {
      "command": "npx",
      "args": ["secureflow", "mcp"]
    }
  }
}
```

See the **[Threat Intelligence MCP Server Guide](./docs/mcp-server.md)** for tool schemas and ArmorIQ intent verification setup.

### 3. Atlassian Forge App (Jira, Confluence, Rovo & Teamwork Graph)

The Atlassian Forge integration lives in **[`forge/SecureFlow/`](./forge/SecureFlow)** (live demo site linked near the top of this README). It connects Jira, Confluence, Rovo Chat, and Atlassian Teamwork Graph to SecureFlow vulnerability findings via:

- **Jira Issue Panel** (`jira:issuePanel` / `secureflow-issue-context-panel`) & **Confluence Byline** (`confluence:contentBylineItem` / `secureflow-confluence-byline`) built with `@forge/react`
- **Rovo Agent & Actions** (`rovo:agent` `secureflow-security-agent`, `triage-security-context`, `query-teamwork-context`, `push-teamwork-context`)
- **MCP Surfaces** (`rovo:mcp` `secureflow-mcp-server` + dynamic HTTP JSON-RPC `webtrigger` `secureflow-mcp-endpoint`)

#### Step A — Validate Manifest Locally (No Atlassian Account Required)

```bash
node -e "import('@forge/manifest').then(async ({ validate }) => console.log(await validate(false, 'forge/SecureFlow/manifest.yml')))"
```

#### Step B — Authenticate, Deploy & Install on an Atlassian Cloud Site

```bash
# 1. Install the Atlassian Forge CLI and authenticate
npm install -g @forge/cli
forge login

# 2. Lint the Forge manifest and handler bundle
cd forge/SecureFlow
npm run lint

# 3. Deploy & install to your Jira/Confluence site (run --upgrade after scope changes)
forge deploy --non-interactive -e development
forge install --non-interactive --upgrade --site <your-site>.atlassian.net --product jira --environment development
forge install --non-interactive --upgrade --site <your-site>.atlassian.net --product confluence --environment development
```

_(Root workspace shortcuts are also available: `npm run forge:deploy` and `npm run forge:install` for `production`.)_

#### Step C — Connect Live SecureFlow Findings Telemetry

1. Sign in to SecureFlow (`http://localhost:9002/dashboard/settings` or your deployed URL) and generate a **Personal API Token** (`sft_...`) with the `findings:read` scope (tested against `GET /api/findings`).
2. Configure the Forge integration either inside the Jira/Confluence panel **Settings** tab (stored in encrypted Forge KVS) or via `forge variables set`:
   - `SECUREFLOW_API_URL`: HTTPS URL of your SecureFlow deployment (note: update `permissions.external.fetch.backend` in `forge/SecureFlow/manifest.yml` if pointing to a custom domain instead of `https://secure-flow-six.vercel.app`)
   - `SECUREFLOW_API_TOKEN`: Your `sft_...` token with `findings:read`
   - `TEAMWORK_GRAPH_QUERY_KEY`: _(optional)_ Persisted Cypher `customQuery` key registered on your Atlassian site
   - `SECUREFLOW_REPOSITORY_ID`: _(optional)_ Filter findings to a specific SecureFlow repository ID

See [`forge/SecureFlow/README.md`](./forge/SecureFlow/README.md) for detailed scope diagnostics, rate-limit backoff behavior, and Rovo prompt examples.

---

## 🧪 Testing & Verification From Scratch

You can verify a fresh clone without live cloud credentials or external databases:

1. **Install & Build Workspaces**

   ```bash
   npm install
   npm run cli:build
   ```

2. **Validate Configuration, OpenAPI & Forge Manifest**

   ```bash
   npx secureflow validate
   npm run verify:openapi
   npm run cli:typecheck
   npm run client:typecheck
   node -e "import('@forge/manifest').then(async ({ validate }) => console.log(await validate(false, 'forge/SecureFlow/manifest.yml')))"
   ```

3. **Run Unit, API Client, CLI & Red-Team Tests**

   ```bash
   # API Client workspace tests
   npm run client:test

   # CLI workspace test suite
   npm run cli:test

   # AI prompt-injection red-team suite (offline with test mocks)
   npm run test:redteam

   # Full Vitest suite
   npm test
   ```

4. **Run Playwright Browser E2E Tests Offline (Optional)**

   `playwright.config.ts` injects offline mock auth/DB flags (`NEXT_PUBLIC_MOCK_DB`, `NEXT_PUBLIC_MOCK_AUTH`, `ALLOW_MOCK_AUTH`) automatically:

   ```bash
   npm run db:gen
   npx playwright install chromium
   npx playwright test e2e/auth.spec.ts --project=chromium
   ```

5. **Formatting & Linting**

   ```bash
   npm run format:check
   npm run lint
   npm run typecheck
   ```

See [`CONTRIBUTING.md`](./CONTRIBUTING.md) and [`docs/setup.md`](./docs/setup.md#9-specialized-ci-workflows--environment-secrets--local-offline-matrix) for the complete offline CI test matrix (including Helm chart tests and k6 load tests).

---

## 🔑 Environment Variables Reference

| Variable                  | Required | Description                                                                                               |
| ------------------------- | -------- | --------------------------------------------------------------------------------------------------------- |
| `DATABASE_URL`            | ✅       | PostgreSQL connection string (Direct/Standard)                                                            |
| `DATABASE_POOL_URL`       | ✅       | Set to the same URL as `DATABASE_URL` for local PostgreSQL.                                               |
| `DB_POOL_MAX`             | ⬜       | Max connections per serverless function instance (default: 10)                                            |
| `GROQ_API_KEY`            | ✅       | API key from [console.groq.com](https://console.groq.com)                                                 |
| `AI_PROVIDER`             | ⬜       | AI provider for remediation & explanations: `groq` (default), `ollama`, `vllm`, `openai`, `custom`        |
| `AI_MODEL`                | ⬜       | Model identifier override (e.g. `openai/gpt-oss-20b`, `llama-3.3-70b-versatile`, `llama3`, `gpt-4o-mini`) |
| `AI_BASE_URL`             | ⬜       | Optional API base URL override for local or custom inference gateways (e.g. `http://localhost:11434/v1`)  |
| `GITHUB_APP_ID`           | ✅       | Numeric ID of your GitHub App                                                                             |
| `GITHUB_WEBHOOK_SECRET`   | ✅       | Secret used to verify webhook payloads                                                                    |
| `GITHUB_PRIVATE_KEY`      | ✅       | RSA private key from your GitHub App (`.pem` contents)                                                    |
| `GITHUB_APP_URL`          | ✅       | Public URL of your GitHub App (e.g. `https://github.com/apps/your-app`)                                   |
| `GITHUB_CLIENT_ID`        | ✅       | OAuth Client ID for GitHub login                                                                          |
| `GITHUB_CLIENT_SECRET`    | ✅       | OAuth Client Secret for GitHub login                                                                      |
| `AUTH_SECRET`             | ✅       | Random secret for NextAuth session encryption — generate with `openssl rand -base64 32`                   |
| `ARMORIQ_API_KEY`         | ⬜       | Optional — ArmorIQ SDK key for advanced policy features                                                   |
| `USER_ID`                 | ⬜       | Optional — ArmorIQ user ID                                                                                |
| `AGENT_ID`                | ⬜       | Optional — ArmorIQ agent ID                                                                               |
| `TRUSTED_PROXY_HOP_COUNT` | ⬜       | Trusted proxies in front of the app (default: `0`). Set `1` behind a single proxy — see below             |
| `TRUSTED_PROXY_IPS`       | ⬜       | Optional — comma-separated proxy addresses / IPv4 CIDRs, used instead of a fixed hop count                |
| `DATA_RETENTION_DAYS`     | ⬜       | Optional — Auto-cleanup older findings, scans, and audit logs (default: unset / keep forever)             |
| `SCAN_CACHE_TTL_SECONDS`  | ⬜       | Scan deduplication cache TTL in seconds (default: `86400` / 24 hours)                                     |

### Trusted proxies and rate limiting

Rate limits are bucketed per client IP, and that IP is derived from
`X-Forwarded-For`. Because any caller can put whatever they like at the front of
that header, the app has to know how many hops in front of it are actually
trustworthy — otherwise a caller can vary the header and land in a fresh bucket
on every request, which makes every rate limit unenforceable.

Set `TRUSTED_PROXY_HOP_COUNT` to the number of proxies between the internet and
the app:

| Deployment                              | Value             |
| --------------------------------------- | ----------------- |
| Vercel / Render / Fly / a single nginx  | `1`               |
| Cloudflare in front of one of the above | `2`               |
| App exposed directly, no proxy          | `0` (the default) |

With `0` (or when the variable is unset), the forwarding headers are ignored
entirely — nothing in front of the app is authoritative, so nothing in them is
believed. Every caller then shares one rate-limit bucket, so **behind a proxy
you must set this**, or one busy client throttles everyone. The app logs a
one-time warning when it sees forwarding headers with the variable unset.

If the hop count varies (multiple ingress paths), set `TRUSTED_PROXY_IPS`
instead — e.g. `TRUSTED_PROXY_IPS=10.0.0.0/8,192.168.1.1`. The chain is then
walked from the right past known proxies rather than counting a fixed number of
hops. IPv4 CIDR blocks and bare addresses are supported; IPv6 entries are matched
exactly.

### Data retention and automated cleanup

Findings and audit logs accumulate over time. Self-hosters can bound storage growth by configuring `DATA_RETENTION_DAYS`:

```env
# Optional: Auto-cleanup findings and audit logs older than N days (off by default)
DATA_RETENTION_DAYS=90
```

Retention operations can be executed via the unified CLI script:

- **CLI Dry Run (default)**: `npm run retention` (reports eligible counts without modifying the database)
- **CLI Applied Deletion**: `npm run retention -- --apply` (purges eligible older records in batches)
- **CLI Custom Window**: `npm run retention -- --days=30 --apply`
- **CLI Custom Batch Size**: `npm run retention -- --batch-size=200 --apply`
- **CLI Target Isolation**: `npm run retention -- --only=auditLog --apply`

> 🛡️ **Safety Guarantee**: The retention cleanup strictly deletes older `Finding`, `ScanResult`, and `AuditLog` rows in safe batches. It **never deletes users, repositories, or policies**.

### 🤖 Configurable AI Models for Remediation & Explanations

The AI model powering vulnerability remediation patches and interactive security explanations can be configured via environment variables without modifying code. This enables operators to choose faster, cheaper, or air-gapped local models.

| Variable      | Supported Values                             | Default                                                                                                                                      | Description                                            |
| ------------- | -------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ |
| `AI_PROVIDER` | `groq`, `ollama`, `vllm`, `openai`, `custom` | `groq`                                                                                                                                       | Backend inference provider                             |
| `AI_MODEL`    | Any model identifier or tag                  | `openai/gpt-oss-20b` (for `groq`), `llama3` (for `ollama`), `meta-llama/Meta-Llama-3-8B-Instruct` (for `vllm`), `gpt-4o-mini` (for `openai`) | Model used for analysis and patch generation           |
| `AI_BASE_URL` | Valid HTTP/HTTPS endpoint                    | Provider default (`http://localhost:11434/v1` for Ollama, `http://localhost:8000/v1` for vLLM)                                               | Endpoint base URL for custom gateways or local engines |

#### Examples

**Alternative cloud models with Groq:**

```env
AI_PROVIDER=groq
AI_MODEL=groq/llama-3.3-70b-versatile
```

**Local air-gapped inference with Ollama:**

```env
AI_PROVIDER=ollama
AI_MODEL=codellama
AI_BASE_URL=http://localhost:11434/v1
```

**Enterprise custom or on-prem gateway:**

```env
AI_PROVIDER=custom
AI_MODEL=my-fine-tuned-model
AI_BASE_URL=https://llm.corp.internal/v1
```

#### Startup Validation & Verbose Mode

At application or CLI startup, configuration values are validated immediately to prevent silent failures. Run with `--verbose` (or set `LOG_LEVEL=verbose`) to inspect the active model:

```bash
secureflow scan --verbose
# Output:
# ℹ️  [SecureFlow] Active AI model: provider=groq, model=openai/gpt-oss-20b
```

#### CI/CD Quality Gates (`--fail-on`) & Exit Codes

Configure failure thresholds for CI/CD pipelines to fail only when findings reach a chosen severity:

```bash
# Fail only if critical or high findings are detected
secureflow scan --fail-on high

# Zero-tolerance mode: fail on any finding
secureflow scan --fail-on low

# Advisory mode: report findings without failing the pipeline
secureflow scan --fail-on none
```

| Exit Code | Meaning                                                                             |
| :-------: | :---------------------------------------------------------------------------------- |
|    `0`    | Scan passed; findings are strictly below the `--fail-on` threshold (or 0 findings). |
|    `1`    | Scan threshold met or exceeded; findings at or above the threshold were found.      |
|    `2`    | Scan error (e.g. git failure, missing repository, or unreadable scan tree).         |

Before exiting, SecureFlow outputs a concise one-line count per severity:

```text
Findings by severity: critical: 0, high: 2, medium: 1, low: 0
```

---

## 📝 Available Scripts

| Script                     | Description                                                                        |
| -------------------------- | ---------------------------------------------------------------------------------- |
| `npm run dev`              | Start dev server on port 9002 with Turbopack                                       |
| `npm run build`            | Build for production (with bundle analyzer)                                        |
| `npm run start`            | Start production server                                                            |
| `npm run worker`           | Start BullMQ background scan & webhook worker (`scripts/start-worker.ts`)          |
| `npm test`                 | Run Vitest unit & integration test suite                                           |
| `npm run test:redteam`     | Run offline AI prompt-injection red-team suite                                     |
| `npm run cli:build`        | Compile `packages/cli` TypeScript package                                          |
| `npm run cli:test`         | Run `packages/cli` test suite                                                      |
| `npm run cli:typecheck`    | Typecheck `packages/cli` workspace                                                 |
| `npm run client:test`      | Run `@secureflow/api-client` tests                                                 |
| `npm run client:typecheck` | Typecheck `@secureflow/api-client` workspace                                       |
| `npm run verify:openapi`   | Verify `openapi.yaml` matches API routes                                           |
| `npm run lint`             | Run ESLint across repository                                                       |
| `npm run format`           | Format repository files with Prettier                                              |
| `npm run format:check`     | Verify Prettier formatting                                                         |
| `npm run typecheck`        | Run TypeScript compiler checks                                                     |
| `npm run db:gen`           | Generate Prisma Client                                                             |
| `npm run db:migrate`       | Run Prisma migrations                                                              |
| `npm run db:push`          | Push schema to DB without migrations                                               |
| `npm run db:seed`          | Seed default policy templates                                                      |
| `npm run db:backup`        | Create timestamped compressed PostgreSQL backup (`pg_dump`)                        |
| `npm run db:restore`       | Restore backup into PostgreSQL (`pg_restore`, requires `--force` for non-empty DB) |
| `npm run db:verify-backup` | Restore into ephemeral database and verify table counts & migrations               |
| `npm run genkit:dev`       | Start Genkit AI development environment                                            |
| `npm run retention`        | Unified data retention runner (dry-run default; pass `-- --apply` to delete)       |
| `npm run forge:deploy`     | Deploy Atlassian Forge app (`forge/SecureFlow`) to production                      |
| `npm run forge:install`    | Upgrade Atlassian Forge installation in production                                 |
| `npm run docs:build`       | Build VitePress documentation site and check internal links                        |

---

## 🔒 Defense Strategy (Security Policies)

SecureFlow ships with pre-built policy templates that are seeded into the database. Users can toggle them on/off from the dashboard — think of it as briefing the crew before every job.

| Policy                                   | Severity | Default |
| ---------------------------------------- | -------- | ------- |
| Enforce Parameterized Queries            | HIGH     | ✅ On   |
| Flag Known-Vulnerable Dependencies       | HIGH     | ✅ On   |
| Prevent PII Logging                      | CRITICAL | Off     |
| Block Internal Network Requests (SSRF)   | HIGH     | Off     |
| Enforce Strict CORS Policies             | MEDIUM   | Off     |
| Prevent Unsafe Deserialization           | CRITICAL | Off     |
| Deprecate Weak Hashing Algorithms        | HIGH     | Off     |
| Deny Public Cloud Storage                | CRITICAL | Off     |
| Prevent Root Execution in Containers     | MEDIUM   | Off     |
| Enforce Smart Contract Reentrancy Guards | CRITICAL | Off     |

---

## 📊 Architecture

SecureFlow links local developer workflows, automated CI/CD pipelines, and pull request audits with a centralized Mission Control dashboard:

- **CLI (`packages/cli/`)**: Standalone developer scanner and git pre-commit hook (`.husky/pre-commit`) providing local secret checking, scan caching, and `--fail-on` quality gates.
- **GitHub Action (`.github/workflows/`)**: Automated CI security analysis via `npx secureflow-cli`, exporting SARIF code scanning reports to GitHub Security.
- **Backend Ingestion & Workers**: Event-driven webhook handler (`/api/webhooks/github`), Redis delivery deduplication, BullMQ fair queue scheduling, and distributed workers.
- **Scanning & Rules Engine**: High-speed deterministic rules for secrets, workflows (`.github/workflows/*.yml`), package dependencies, and IaC manifests.
- **AI Inference Layer**: Groq, Ollama, vLLM, or OpenAI-compatible models producing contextual findings, explanations, and verified remediation diffs via Genkit.
- **Policy Engine (`IQEngine`)**: Evaluates base-branch gate policies (`.secureflow.yml`) and suppresses dismissed triage findings.
- **Mission Control Dashboard (`src/app/dashboard/`)**: Next.js App Router command center for repository monitoring, findings triage, policy management, and audit logs.
- **Database**: PostgreSQL with Prisma ORM for persistent scan telemetry and cryptographic audit ledgers.

> 📐 For the complete architecture, interactive Mermaid diagrams of data flow from scan to dashboard, and step-by-step contributor guides on adding rules, AI providers, and dashboard pages, see the **[Architecture & Contributor Guide](./docs/ARCHITECTURE.md)** and the **[Architecture Decision Records (`docs/adr/`)](./docs/adr/index.md)** explaining key design trade-offs.

---

## 📖 Technical Documentation

For more in-depth details about the architecture, developer API, and security practices of SecureFlow, check out:

- **[Architecture & Contributor Guide](./docs/ARCHITECTURE.md)**: Comprehensive architectural blueprint explaining how **Next.js**, **Prisma**, **Groq**, **Genkit**, **Octokit**, and **ArmorIQ** connect, including Mermaid component, webhook-to-comment sequence, and Prisma ER diagrams, failure-path handling, and contributor extension guides.
- **[Architecture Decision Records (`docs/adr/`)](./docs/adr/index.md)**: Design rationale (`Context`, `Decision`, `Consequences`) for SecureFlow's core architecture choices—BullMQ/Redis workers, Genkit multi-provider LLM orchestration, PostgreSQL/Prisma persistence, and Auth.js GitHub OAuth & RBAC.
- **[Safe Upgrade Guide](./docs/upgrade.md)**: Standardized step-by-step operator checklist for upgrading SecureFlow releases, applying Prisma migrations, verifying `/api/health` and `/api/version`, and executing zero-data-loss rollbacks.
- **[Backup & Restore Guide (Shell Scripts & Managed Postgres)](./docs/backup-restore.md)**: Step-by-step `pg_dump` / `pg_restore` backup and restore workflows using `scripts/backup.sh` and `scripts/restore.sh` for Docker Compose, Neon, and Supabase, including post-restore Prisma migration handling.
- **[Database Backup, Restore & Verification Guide](./docs/database-backup-restore.md)**: Procedures for compressed PostgreSQL dumps (`pg_dump`), safe restores with non-empty database safety guards, ephemeral database verification, Linux `cron`, and Kubernetes `CronJob` scheduling.
- **[Local Development Setup](./docs/setup.md)**: Step-by-step guide to acquiring every credential (Prisma/PostgreSQL, Groq, GitHub App, GitHub OAuth/NextAuth, Redis) needed to run SecureFlow locally.
- **[Adding a Built-In Policy](./docs/adding-a-policy.md)**: Step-by-step contributor guide with an end-to-end example, pre-merge checklist, and copy-paste Vitest test template for extending `BUILT_IN_POLICIES`.
- **[Troubleshooting Guide](./docs/troubleshooting.md)**: Symptom → cause → fix reference for missing PR comments, `401`/`403` GitHub API and webhook errors, missing permissions/events, stuck checks, and inspecting/redelivering GitHub **Recent Deliveries**.
- **[Kubernetes Deployment & Egress Hardening](./docs/deployment.md)**: Production deployment architecture, zero-trust network policies, and egress rule whitelisting for backend worker pods.
- **[System Blueprint](./docs/blueprint.md)**: Explains the application blueprint, core capabilities, style guidelines, visual tokens, and heist-themed copywriting dictionary.
- **[API Reference](./docs/api.md)**: Provides exhaustive details on HTTP endpoints, authentication, rate limits, error formats, and system types.
- **[Threat Model & STRIDE Analysis](./docs/threat-model.md)**: Comprehensive threat modeling across webhook ingestion, BullMQ worker queues, static scanning, LLM providers, PostgreSQL audit ledgers, and outbound dispatchers, detailing mitigations, trust boundaries, and residual risks.
- **[Deterministic Security Rules Reference](./docs/rules.md)**: Auto-generated catalog of every deterministic security rule (Rule ID, CWE mapping, severity, supported languages, vulnerable/safe fixture examples, and `.secureflow.json` disable keys).
- **[Data Handling & Privacy](./docs/data-handling.md)**: Documents every data flow item (purpose, location, masking, retention, deletion paths), self-hosting for zero cloud egress, and settings that minimize code sent or stored.
- **[AI Security & Prompt Injection Defense](./docs/security/prompt-injection.md)**: Documents the threat vector, policy isolation boundaries, pre-filtering layers, and UI indicators used to protect against LLM prompt injection attacks.
- **[Threat Intelligence MCP Server](./docs/mcp-server.md)**: Guide to connecting IDE agents (Cursor, Claude Desktop, Windsurf) to the SecureFlow CLI MCP server with ArmorIQ cryptographic intent verification.
- **[QNX 8.0 (QNX Everywhere) End-to-End Codelab](./docs/qnx8-codelab.md)**: Self-contained walkthrough and reproducible C/C++ real-time resource manager sample targeting QNX SDP 8.0 (`qcc`, QEMU / hardware) with SecureFlow CLI, policy, and MCP audits.
- **[Local Inference & VRAM Guide](./docs/local-inference.md)**: Hardware/VRAM requirements, memory management, and environment variables for air-gapped scanning with local Ollama and vLLM models.
- **[Operator Runbook](./docs/runbook.md)**: Operational troubleshooting guide for scan outages, webhook delivery failures, queue/Redis stalls, Groq rate limits, database pooling errors, and proxy configuration.
- **[Webhook Load Testing](./docs/load-testing.md)**: Performance benchmarks and k6 load testing suite for webhook ingestion throughput and response latency.
- **[Status Badge](./docs/status-badge.md)**: Embed a live SVG badge in your README showing the latest scan status.
- **[VS Code Extension & Publishing](./docs/vscode-extension.md)**: Run SecureFlow scans on save or on demand inside VS Code with Problems diagnostics, hover fixes, and Marketplace publishing steps.
- **[JetBrains Plugin & Publishing](./docs/jetbrains-plugin.md)**: Run SecureFlow scans on save or on demand inside IntelliJ IDEA, PyCharm, and WebStorm with editor annotations, a grouped findings tool window, and Marketplace publishing steps.
- **[Browser Extension & Publishing](./docs/browser-extension.md)**: Build, configure, and publish the Chrome & Firefox extension that shows PR verdicts and top findings directly on connected GitHub pull requests.

---

## 🏷️ Status Badge

Add a security-status badge to your repository README:

```markdown
<!-- From GitHub Actions workflow -->

[![SecureFlow Status](https://raw.githubusercontent.com/OWNER/REPO/main/.github/badges/secureflow.svg)](https://github.com/OWNER/REPO/actions)

<!-- Or from hosted SecureFlow instance -->

[![SecureFlow Status](https://secure-flow-six.vercel.app/api/badge/OWNER/REPO)](https://secure-flow-six.vercel.app)
```

The badge reflects the latest scan: **passing** (green), **review required** (yellow), **blocked** (red), or **error** / **unknown** (grey). It can be generated automatically in GitHub Actions workflows (`action.yml`) with configurable styles (`status`, `findings`, or `severity`) or served dynamically via the live API. See the [Status Badge docs](./docs/status-badge.md) for full instructions and examples.

---

## 🤝 Contributing

Every good heist needs a crew! Contributions are welcome from developers of all skill levels.

For a comprehensive, self-contained guide covering prerequisites, running the CLI and dashboard locally, running tests with zero cloud credentials, and our full PR checklist, please read **[CONTRIBUTING.md](./CONTRIBUTING.md)**. To understand how the CLI, GitHub Action, Dashboard, and AI layer connect, explore the **[Architecture & Contributor Guide](./docs/ARCHITECTURE.md)**.

### 🎯 Issue Difficulty Labels

We label open issues by difficulty so you can immediately find work suited to your experience:

- 🟢 **[`level1`](./CONTRIBUTING.md#🟢-level1-beginner--good-first-issue)** (**Beginner / Good First Issue**): Isolated bug fixes, documentation, styling, accessibility contrast, and unit tests (1–2 files).  
  _Examples_: Severity badge contrast ratios, `--no-color` CLI support, snapshot tests.  
  👉 [Browse `level1` issues](https://github.com/GauravKarakoti/SecureFlow/labels/level1)
- 🟡 **[`level2`](./CONTRIBUTING.md#🟡-level2-intermediate--feature-enhancement)** (**Intermediate / Feature Enhancement**): CLI subcommands, UI components, state synchronization, and database migrations (3–6 files).  
  _Examples_: Interactive `secureflow init` command, `--since REF` diff scanning, Dark mode toggle, side-by-side code viewer.  
  👉 [Browse `level2` issues](https://github.com/GauravKarakoti/SecureFlow/labels/level2)
- 🔴 **[`level3`](./CONTRIBUTING.md#🔴-level3-advanced--architectural-work)** (**Advanced / Architectural Work**): Core scanning engines, BullMQ queue workers, LLM orchestration, and cryptography (7+ files).  
  _Examples_: Configurable AI model providers, DLQ auto-retries, HMAC audit trail chain, k6 load testing.  
  👉 [Browse `level3` issues](https://github.com/GauravKarakoti/SecureFlow/labels/level3)

> 📖 **Full Details & Matrix**: See the **[Issue Difficulty Comparison Matrix in CONTRIBUTING.md](./CONTRIBUTING.md#🎯-issue-difficulty-labels-level1-level2-level3)** for detailed expectations and guidelines.

### Branch Naming Conventions

Create a branch from `main` following the `<type>/<description>` format:

```bash
git checkout -b fix/your-issue-name   # bug fix
git checkout -b feat/your-feature     # new feature
git checkout -b docs/update-readme    # documentation
git checkout -b test/add-unit-tests   # testing
```

### Commit Guidelines

Use [Conventional Commits](https://www.conventionalcommits.org/) for all commit messages:

```bash
git commit -m "fix: description of what you fixed"
git commit -m "feat(cli): description of new feature"
git commit -m "docs: description of documentation change"
```

---

## ❓ FAQ

**How does SecureFlow protect my secrets?**
SecureFlow uses AI to detect hardcoded secrets and sensitive data in your code. It's designed to catch API keys, passwords, tokens, and other credentials that might accidentally be committed to your repository.

**Can I customize the scanning rules?**
Yes! You can create, toggle, and manage custom policies through the dashboard, define custom regex rules directly in `.secureflow.json` with built-in ReDoS backtracking protection, or contribute new built-in templates following [Adding a Built-In Policy](./docs/adding-a-policy.md).

**Can I define custom rules for internal tokens or banned APIs?**
Yes! In `.secureflow.json`, define rules with an `id`, `pattern`, `globs`, `severity`, and `message`. Evaluations are sandboxed with timeouts to prevent regex backtracking hangs, and findings are labeled with `[Custom Rule: <id>]`.

**Is my data sent to external services?**
By default, changed code hunks pass through local secret masking before being sent to Groq with Zero-Data-Retention headers; you can also keep all inference on-premises using Ollama or vLLM (`AI_PROVIDER=ollama` / `--local`), or run `secureflow --no-ai` for deterministic scanning only. See [Data Handling & Privacy](./docs/data-handling.md) for full details on what is sent, stored, masked, and deletable.

**How much does it cost to use SecureFlow?**
SecureFlow is open-source and free to self-host. You'll need a Groq API key (free tier available) and your own PostgreSQL database.

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](./LICENSE) file for details.

---

<div align="center">

**Built with ❤️ to make every Pull Request safer.**

_"The vault is empty. Zero traces left behind." — every clean audit, thanks to The Professor._

**⭐ Star us on GitHub — it helps!**

[Report Bug](https://github.com/GauravKarakoti/SecureFlow/issues) · [Request Feature](https://github.com/GauravKarakoti/SecureFlow/issues) · [View Demo](https://secure-flow-six.vercel.app/)

</div>
