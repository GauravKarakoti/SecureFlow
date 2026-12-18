# 🤝 Contributing to SecureFlow

<div align="center">

[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=for-the-badge)](https://github.com/GauravKarakoti/SecureFlow/pulls)
[![Contributors](https://img.shields.io/github/contributors/GauravKarakoti/SecureFlow?style=for-the-badge)](https://github.com/GauravKarakoti/SecureFlow/graphs/contributors)
[![GitHub issues](https://img.shields.io/github/issues/GauravKarakoti/SecureFlow?style=for-the-badge)](https://github.com/GauravKarakoti/SecureFlow/issues)
[![GitHub pull requests](https://img.shields.io/github/issues-pr/GauravKarakoti/SecureFlow?style=for-the-badge)](https://github.com/GauravKarakoti/SecureFlow/pulls)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/GauravKarakoti/SecureFlow)

</div>

> **First off, thank you for considering contributing to SecureFlow!**  
> It's people like you that make open-source security tools reliable and accessible. This document is a complete, self-contained guide with everything you need to set up the project, run tests, understand issue difficulty labels, and submit high-quality pull requests.

---

## 📋 Table of Contents

- [📜 Code of Conduct](#-code-of-conduct)
- [🎯 Issue Difficulty Labels (level1, level2, level3)](#-issue-difficulty-labels-level1-level2-level3)
  - [Difficulty Comparison Matrix](#difficulty-comparison-matrix)
  - [🟢 level1 (Beginner / Good First Issue)](#-level1-beginner--good-first-issue)
  - [🟡 level2 (Intermediate / Feature Enhancement)](#-level2-intermediate--feature-enhancement)
  - [🔴 level3 (Advanced / Architectural Work)](#-level3-advanced--architectural-work)
- [🚀 Tech Stack](#-tech-stack)
- [💻 Prerequisites & 2-Minute Quickstart](#-prerequisites--2-minute-quickstart)
  - [System Prerequisites](#system-prerequisites)
  - [Quickstart: Clone, Install & Run Tests](#quickstart-clone-install--run-tests)
  - [One-Click Cloud & Container Setup (Dev Containers & GitHub Codespaces)](#one-click-cloud--container-setup-dev-containers--github-codespaces)
- [⚡ Running the Project](#-running-the-project)
  - [1. Running & Testing the CLI (`secureflow`)](#1-running--testing-the-cli-secureflow)
  - [2. Running the Mission Control Dashboard](#2-running-the-mission-control-dashboard)
    - [Option A: Mock Mode (Zero External Credentials)](#option-a-mock-mode-zero-external-credentials--recommended-for-ui-work)
    - [Option B: Docker Compose (PostgreSQL + Redis)](#option-b-docker-compose-postgresql--redis)
    - [Option C: Local PostgreSQL or Cloud Database](#option-c-local-postgresql-or-cloud-database)
  - [3. Running Background Queue Workers](#3-running-background-queue-workers)
- [🧪 Testing Guidelines & Suites](#-testing-guidelines--suites)
- [📁 Branch Naming Conventions](#-branch-naming-conventions)
- [📝 Commit Guidelines (Conventional Commits)](#-commit-guidelines-conventional-commits)
- [🔄 Contribution Lifecycle & Issue Workflow](#-contribution-lifecycle--issue-workflow)
- [✅ Pull Request Process & Complete Checklist](#-pull-request-process--complete-checklist)
  - [PR Verification Commands](#pr-verification-commands)
  - [PR Description Template](#pr-description-template)
  - [Interactive Checklist](#interactive-checklist)
- [💻 Coding Standards](#-coding-standards)
- [🛡️ Adding a Built-In Policy](#adding-a-built-in-policy)
- [📚 Documentation Standards](#-documentation-standards)
- [🏛️ Architecture Decision Records (ADRs)](#-architecture-decision-records-adrs)
- [📦 Changelog (Changesets)](#-changelog-changesets)
- [📁 Folder Structure Explained](#-folder-structure-explained)
- [💡 Tips for First-Time Contributors](#-tips-for-first-time-contributors)
- [❓ FAQ for Contributors](#-faq-for-contributors)
- [🙏 Thank You](#-thank-you)

---

## 📜 Code of Conduct

By participating in this project, you agree to abide by our Code of Conduct. We expect all contributors to:

- Be respectful, constructive, and welcoming to all community members.
- Provide clear, actionable feedback during discussions and code reviews.
- Focus on what is best for the security and usability of the project.
- Show empathy and patience toward fellow contributors of all experience levels.

---

## 🎯 Issue Difficulty Labels (level1, level2, level3)

SecureFlow categorizes open issues with difficulty labels to help you find tasks suited to your experience level and time commitment:

### Difficulty Comparison Matrix

| Label        | Target Contributor                      | Scope & Complexity                                                                | Typical Files Touched    | Expected Knowledge                                                   | Real SecureFlow Examples                                                                       |
| :----------- | :-------------------------------------- | :-------------------------------------------------------------------------------- | :----------------------- | :------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------- |
| **`level1`** | New contributors, students, quick fixes | Small, isolated bug fixes, documentation, styling, accessibility                  | 1–2 files                | Basic TypeScript/React, Git, Vitest                                  | Badge contrast ratios, `--no-color` CLI support, snapshot tests, documentation links           |
| **`level2`** | Experienced contributors                | Feature enhancements, CLI flags/subcommands, UI components, state sync            | 3–6 files                | Next.js App Router, Tailwind, Node.js CLI, Prisma schema             | `secureflow init` command, `--since REF` diff scan, Dark mode toggle, side-by-side code viewer |
| **`level3`** | Core contributors, security engineers   | Architectural changes, core scanning algorithms, queue workers, LLM orchestration | 7+ files / cross-cutting | Concurrency, BullMQ, Genkit/Groq LLMs, Cryptography, k6 load testing | Configurable AI model providers, DLQ auto-retries, HMAC audit trail chain, k6 load testing     |

---

### 🟢 `level1` (Beginner / Good First Issue)

**What it means:**

- Self-contained and isolated tasks with clear specifications.
- Requires modifying or creating only 1 or 2 files.
- No complex state management, database migrations, or distributed architecture.
- Perfect for getting comfortable with the codebase, development setup, and PR workflow.

**Concrete Examples:**

1. **Accessibility & Contrast Enhancements**:
   - _Example_: Adjusting badge contrast ratios in `src/lib/severity-theme.ts` to satisfy WCAG AA (4.5:1 ratio) and adding `aria-label` / `role="status"` attributes to `src/components/ui/severity-badge.tsx`.
2. **CLI Output Formatting & Standard Conventions**:
   - _Example_: Supporting the `NO_COLOR` standard and `--no-color` flag in `packages/cli/src/lib/tui.ts` to disable ANSI escape sequences when piping output to files or CI viewers.
3. **Snapshot & Unit Tests**:
   - _Example_: Adding snapshot tests in `packages/cli/src/lib/tui.snapshot.test.ts` to prevent terminal UI layout regressions on tables and summary banners.
4. **Documentation & Typos**:
   - _Example_: Fixing broken documentation links, clarifying prerequisites in guides, or updating JSDoc comments on utility functions.

---

### 🟡 `level2` (Intermediate / Feature Enhancement)

**What it means:**

- Multi-component features or user-facing enhancements across the web dashboard or CLI.
- Touches 3 to 6 files across components, routes, and tests.
- Involves state management, CLI argument parsing, URL query parameter synchronization, or database schema additions.
- Requires understanding how multiple modules interact.

**Concrete Examples:**

1. **Interactive CLI Initialization (`secureflow init`)**:
   - _Example_: Adding `packages/cli/src/config.ts` and wiring `secureflow init` in `packages/cli/src/index.ts` to prompt users for scan paths, fail-on thresholds, and AI remediation, writing a commented `.secureflowrc.json`, while supporting `--yes` and `--force`.
2. **Git Diff Scanning (`--since REF`)**:
   - _Example_: Adding `--since <ref>` in `packages/cli/src/git.ts` and `packages/cli/src/index.ts` to scan only added, modified, and renamed files compared to a branch (e.g. `origin/main`), skipping deleted files, and handling non-git directories gracefully.
3. **Dark / Light / System Theme Toggle**:
   - _Example_: Creating `src/components/theme-toggle.tsx`, persisting preference in `localStorage`, handling system preference changes, and preventing flashes of unstyled content in `src/app/layout.tsx`.
4. **Side-by-Side Code Context & Remediation Viewer**:
   - _Example_: Building `src/components/findings/code-context-viewer.tsx` and the dedicated `/dashboard/findings/[id]` route to display vulnerable code lines alongside AI-suggested fixes with one-click copy buttons.
5. **Findings Table Filter & URL State Synchronization**:
   - _Example_: Updating `src/components/findings/findings-table.tsx` to keep search text, severity filter dropdowns, and pagination in sync with browser URL search parameters and the browser history.

---

### 🔴 `level3` (Advanced / Architectural Work)

**What it means:**

- Deep architectural changes, performance optimizations, or mission-critical security features.
- Cross-cutting impact touching core scanning engines, asynchronous BullMQ workers, LLM orchestration, or cryptographic guarantees.
- Requires advanced understanding of concurrency, failure modes, dead-letter queues, streaming responses, or distributed caching.

**Concrete Examples:**

1. **Configurable AI Provider & Model Engine**:
   - _Example_: Abstracting remediation and explanation flows in `src/ai/model-config.ts` to allow switching between Groq, Ollama, vLLM, and OpenAI via `AI_PROVIDER`, `AI_MODEL`, and `AI_BASE_URL` with startup validation and fallback chains.
2. **BullMQ Worker Queue Resiliency & DLQ Auto-Retries**:
   - _Example_: Designing dead-letter queue (DLQ) retry strategies in `src/lib/queue/worker.ts` and `src/lib/queue/dlq-auto-retry.ts` with exponential backoff and job state transitions.
3. **Cryptographic Audit Trail Verification**:
   - _Example_: Implementing HMAC-SHA256 signature chains in `src/lib/security/hmacSigner.ts` and `scripts/verify-audit-chain.ts` to detect tampering or missing entries in the immutable security audit log.
4. **High-Concurrency Webhook Load Testing**:
   - _Example_: Authoring Grafana k6 performance scenarios in `load-tests/webhook.k6.js` that generate synthetic HMAC-signed GitHub webhook payloads to evaluate rate-limiting thresholds and worker pool saturation.

---

## 🚀 Tech Stack

Before diving in, take a moment to review our primary stack:

- **Web Application**: Next.js 16 (App Router), React 19, TypeScript
- **Styling & Components**: Tailwind CSS, Radix UI primitives, Lucide React
- **CLI**: Node.js CLI workspace (`packages/cli/`), TypeScript, Zod, Model Context Protocol (MCP) SDK
- **Database & Cache**: PostgreSQL with Prisma ORM, Redis (Upstash / ioredis)
- **Background Jobs**: BullMQ distributed task queues
- **Testing**: Vitest (Unit & Integration), Playwright (E2E & Accessibility with `@axe-core/playwright`), k6 (Load Testing)
- **AI & LLM**: Groq SDK (`openai/gpt-oss-20b`), Genkit AI flows, ElevenLabs (Audio debriefs)
- **Security & Linters**: ESLint, Prettier, Spectral (OpenAPI), Changesets

> 📖 **Architecture Deep Dive**: For complete visual diagrams tracing webhook receipt, BullMQ queues, scanning pipelines, policy evaluation, and check runs, see **[docs/architecture.md](./docs/architecture.md)**.

---

## 💻 Prerequisites & 2-Minute Quickstart

A new contributor can clone the repository, install dependencies, and run all unit and integration tests **using only this guide**, without needing any cloud credentials, API keys, or running databases.

### System Prerequisites

Make sure the following tools are installed on your machine:

| Requirement             | Minimum Version   | Recommended         | Notes                                                                                |
| :---------------------- | :---------------- | :------------------ | :----------------------------------------------------------------------------------- |
| **Node.js**             | `>= 22.0.0`       | `22 LTS` / `24 LTS` | Check `.nvmrc` (`nvm use` or `fnm use`; verified via `npm run verify:node-versions`) |
| **npm**                 | `>= 10.0.0`       | Latest              | Comes bundled with Node.js                                                           |
| **Git**                 | `>= 2.30.0`       | Latest              | Required for CLI git diffing features                                                |
| **Docker** _(Optional)_ | Docker Compose v2 | Latest              | Only needed if running full Postgres/Redis locally                                   |

### Quickstart: Clone, Install & Run Tests

```bash
# 1. Clone your fork locally
git clone https://github.com/YOUR_USERNAME/SecureFlow.git
cd SecureFlow

# 2. Install workspace dependencies
npm install

# 3. Create a local environment file
cp .env.example .env

# 4. Run the test suite immediately
npm test
```

> 💡 **Why `npm test` works out of the box**:  
> The test runner automatically sets `GROQ_API_KEY=test-key` and uses mock adapters for the database, GitHub App, and Redis. You do **not** need to sign up for Groq, GitHub Developer accounts, or run a local database just to run tests or work on features!

### One-Click Cloud & Container Setup (Dev Containers & GitHub Codespaces)

SecureFlow provides a fully automated **Dev Container** setup that works out-of-the-box in GitHub Codespaces and VS Code Remote - Containers. It starts Node.js 22, PostgreSQL 16, and Redis services using Docker Compose, automatically installs dependencies, configures local environment defaults, and runs migrations.

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/GauravKarakoti/SecureFlow)

#### Option 1: GitHub Codespaces (One-Click in Your Browser)

1. Click the **Open in GitHub Codespaces** badge above (or navigate to your fork on GitHub and click **Code > Codespaces > Create codespace on main**).
2. The devcontainer automatically boots and runs `postCreateCommand` (`npm ci`, safe local `.env` creation, and Prisma migrations).
3. Once loaded, run `npm test` or `npm run dev` to start developing immediately.

#### Option 2: VS Code Dev Containers (Local Docker)

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and the [Dev Containers extension](https://marketplace.visualstudio.com/items?itemName=ms-vscode-remote.remote-containers) in VS Code.
2. Clone your fork and open the `SecureFlow` folder in VS Code.
3. When prompted with **Reopen in Container**, click it (or press `F1` / `Ctrl+Shift+P` and choose **Dev Containers: Reopen in Container**).
4. The devcontainer boots the `app`, PostgreSQL, and Redis containers, forwards ports `9002` (web dashboard), `5432` (PostgreSQL), and `6379` (Redis), and preinstalls ESLint, Prettier, Prisma, and Playwright extensions.

---

## ⚡ Running the Project

### 1. Running & Testing the CLI (`secureflow`)

The SecureFlow CLI lives in the `packages/cli/` workspace and provides developer-facing pre-commit scanning, SBOM inspection, and threat intelligence MCP tooling.

#### Building the CLI

```bash
# Compile CLI TypeScript code into packages/cli/dist/
npm run cli:build
```

#### Running CLI Commands

Once built, you can run the CLI via `npx secureflow` from anywhere in the repository:

```bash
# View all CLI commands and available options
npx secureflow --help

# Initialize a .secureflowrc.json configuration file
npx secureflow init

# Initialize with defaults non-interactively (useful for CI scripts)
npx secureflow init --yes

# Scan staged git files for hardcoded secrets and security violations
npx secureflow scan

# Scan only files added, modified, or renamed compared to a git branch
npx secureflow scan --since origin/main

# Scan with plain-text output (disables ANSI colors)
npx secureflow scan --no-color

# Export findings in machine-readable SARIF or JSON formats
npx secureflow scan --format sarif -o results.sarif
npx secureflow scan --format json -o results.json

# Analyze software bill of materials (SBOM) manifests for CVEs
npx secureflow sbom package.json
```

#### Running CLI Unit & Integration Tests

```bash
# Run the complete CLI test suite (700+ tests including parser, ignore, and diff tests)
npm run cli:test

# Run TypeScript type check on CLI source
npm run cli:typecheck
```

For instructions on cutting npm, standalone binary, and Homebrew releases, see [docs/cli-publishing.md](./docs/cli-publishing.md).

---

### 2. Running the Mission Control Dashboard

You have three flexible options for running the web dashboard locally depending on your task:

#### Option A: Mock Mode (Zero External Credentials — Recommended for UI Work)

If you are working on dashboard UI, components, navigation, finding views, or themes, you do not need real cloud accounts. Enable mock mode in your `.env`:

```env
NEXT_PUBLIC_MOCK_AUTH=true
ALLOW_MOCK_AUTH=true
```

Then start the development server:

```bash
npm run dev
```

Open [http://localhost:9002](http://localhost:9002) in your browser. You can log in with one click via Mock Auth and interact with mock findings, policies, and audit logs.

#### Option B: Docker Compose (PostgreSQL + Redis)

If you want a complete local environment with a real database and cache:

```bash
# 1. Start PostgreSQL and Redis containers in the background
docker compose up -d db redis

# 2. Generate Prisma client & apply database migrations
npm run db:gen
npm run db:migrate
npm run db:seed

# 3. Start the Next.js development server
npm run dev
```

#### Option C: Local PostgreSQL or Cloud Database

If you prefer running PostgreSQL natively or via Neon:

1. Configure `DATABASE_URL` and `DATABASE_POOL_URL` in `.env`.
2. Run database setup:
   ```bash
   npm run db:gen
   npm run db:migrate
   npm run db:seed
   ```
3. Start the dev server:
   ```bash
   npm run dev
   ```

---

### 3. Running Background Queue Workers

SecureFlow offloads heavy scans, SBOM queries, and webhook events to BullMQ workers.

To start the background worker process in a separate terminal:

```bash
npm run worker
```

---

## 🧪 Testing Guidelines & Suites

We prioritize deterministic, fast, and comprehensive testing. Always ensure relevant suites pass before opening a PR:

| Command                         | Scope                | Description                                                                     |
| :------------------------------ | :------------------- | :------------------------------------------------------------------------------ |
| `npm test`                      | Unit & Integration   | Runs all root and workspace unit tests via Vitest                               |
| `npm run test:coverage`         | Root Coverage        | Runs root unit & integration suite with v8 coverage and threshold enforcement   |
| `npm run test:mutation`         | Mutation Testing     | Runs Stryker mutation tests on scanner, secret-masking, and blocking modules    |
| `npm run cli:test`              | CLI Workspace        | Runs all 700+ CLI parser, argument, and diff integration tests                  |
| `npm run cli:test:coverage`     | CLI Coverage         | Runs CLI tests with v8 coverage and threshold enforcement                       |
| `npm run typecheck`             | TypeScript           | Verifies root and dashboard types with `tsc --noEmit`                           |
| `npm run cli:typecheck`         | TypeScript           | Verifies CLI types against `packages/cli/tsconfig.json`                         |
| `npm run lint`                  | ESLint               | Lints TypeScript and React source code                                          |
| `npm run format:check`          | Prettier             | Checks code formatting adheres to repository standards                          |
| `npm run format`                | Prettier             | Automatically formats all files with Prettier                                   |
| `npm run test:a11y`             | Accessibility (a11y) | Runs Playwright `@axe-core/playwright` accessibility audit                      |
| `npm run test:e2e`              | End-to-End           | Runs Playwright browser end-to-end tests                                        |
| `npm run test:e2e:webhook-flow` | Full Postgres E2E    | Runs signed webhook → scan → DB findings → PR comment/check run → dashboard E2E |
| `npm run test:visual`           | Visual Regression    | Runs Playwright visual regression snapshot tests for key pages                  |
| `npm run test:visual:update`    | Visual Regression    | Updates baseline visual snapshots in `e2e/__screenshots__/`                     |
| `npm run db:check-drift`        | Prisma               | Verifies that Prisma schema and migrations are in sync                          |
| `npm run lint:openapi`          | OpenAPI              | Validates `openapi.yaml` with Spectral linter                                   |
| `npm run verify:openapi`        | OpenAPI              | Checks that all public API routes are documented in `openapi.yaml`              |
| `npm run analyze`               | Bundle Analysis      | Generates `@next/bundle-analyzer` HTML reports for client & server              |
| `npm run check:bundle-budget`   | Performance Budgets  | Compares per-route JS sizes against budgets in `bundle-budget.json`             |
| `npm run lhci:audit`            | Lighthouse CI        | Audits login & dashboard against `lighthouse-budget.json`                       |
| `npm run test:helm`             | Helm Chart           | Runs `helm-unittest` test suites under `helm/secureflow/tests/`                 |
| `npm run test:helm:all`         | Helm Chart           | Runs full lint, rendering, and contract suite (`scripts/test-helm-chart.sh`)    |

### Running Specific Tests

```bash
# Run a specific test file
npx vitest run src/lib/severity.test.ts

# Run tests in interactive watch mode
npx vitest src/components/theme-toggle.test.tsx

# Run scanner prompt golden regression tests (mocked, zero LLM cost)
npx vitest run src/lib/armor/prompt-regression.test.ts
```

### 📊 Coverage Thresholds & CI Job Summaries

Both the root application and the CLI package enforce minimum v8 coverage thresholds so new code cannot silently reduce test coverage:

| Package             | Config File                     | Lines | Statements | Functions | Branches |
| :------------------ | :------------------------------ | ----: | ---------: | --------: | -------: |
| `secureflow` (root) | `vitest.config.ts`              | `78%` |      `78%` |     `80%` |    `70%` |
| `packages/cli`      | `packages/cli/vitest.config.ts` | `82%` |      `82%` |     `85%` |    `73%` |

```bash
# Run root coverage locally (fails if coverage drops below thresholds)
npm run test:coverage

# Build CLI and run CLI coverage locally
npm run cli:build && npm run cli:test:coverage

# Preview the combined per-package Markdown summary
node scripts/write-coverage-summary.mjs
```

- **CI Enforcement & Fork PR Support**: The `Core CI Pipeline` workflow ([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)) runs `npm run test:coverage` in `test` and `npm run test:coverage` in `cli` (failing the build if any threshold is missed), then runs the read-only `coverage-summary` job (`node scripts/write-coverage-summary.mjs`) to post a per-package table to `$GITHUB_STEP_SUMMARY`. Because the summary uses GitHub Actions job summaries with `contents: read` and skips Codecov uploads on forked PRs, forked pull requests run without requiring any repository secrets.

### ⎈ Testing the Helm Chart Locally

SecureFlow uses [`helm-unittest`](https://github.com/helm-unittest/helm-unittest) to unit-test Kubernetes manifests generated by the Helm chart without requiring an active cluster. Tests live under `helm/secureflow/tests/` and cover `Deployment`, `Service`, `Ingress`, `ServiceMonitor`, and secret providers with default and overridden values.

#### 1. Prerequisites

Install [Helm](https://helm.sh/docs/intro/install/) (v3.12+). Then install the `helm-unittest` plugin:

```bash
helm plugin install https://github.com/helm-unittest/helm-unittest.git
```

#### 2. Running Helm Unit Tests

```bash
# Run all Helm unit tests
helm unittest helm/secureflow

# Or via npm script
npm run test:helm

# Run a specific template test suite
helm unittest -f 'tests/deployment_test.yaml' helm/secureflow
helm unittest -f 'tests/hpa_test.yaml' helm/secureflow
helm unittest -f 'tests/service_test.yaml' helm/secureflow
helm unittest -f 'tests/ingress_test.yaml' helm/secureflow
helm unittest -f 'tests/servicemonitor_test.yaml' helm/secureflow
helm unittest -f 'tests/secret_test.yaml' helm/secureflow
```

#### 3. Running Chart Linting & Contract Verification

```bash
# Lint the chart templates with required secrets
helm lint helm/secureflow --set secrets.authSecret=local-test-only

# Run chart-testing (ct lint)
ct lint --config .github/ct.yaml --charts helm/secureflow

# Run the complete lint, render, and contract verification script
bash scripts/test-helm-chart.sh
# Or via npm script
npm run test:helm:all
```

### ⚡ JavaScript Bundle Size & Lighthouse Performance Budgets

To prevent silent performance regressions where new dependencies make the dashboard heavier and slower, SecureFlow enforces automated bundle size budgets and Lighthouse score gates.

#### 1. Bundle Size Budgets (`bundle-budget.json`)

Per-route first-load JavaScript budgets are configured in one file: [`bundle-budget.json`](./bundle-budget.json). In CI (`.github/workflows/ci.yml`), `npm run check:bundle-budget` runs right after `npm run build`, extracts JavaScript chunk sizes (`.js`/`.mjs`) from Next.js build manifests (`.next/app-build-manifest.json` and `.next/build-manifest.json`), prints a size-vs-budget summary table to the job log (and `$GITHUB_STEP_SUMMARY`), and checks every configured route against:

- **Absolute Limit (`budgetKb`)**: Maximum allowed first-load JavaScript size for that route.
- **Growth Threshold (`maxRouteGrowthPercent` & `maxRouteGrowthKb`)**: Maximum allowed increase relative to the recorded baseline.
- **Build & Route Presence**: Fails immediately with guidance if `.next` build manifests are missing or a configured route is missing from the build output.

```bash
# Build first, then run bundle budget verification locally
npm run build && npm run check:bundle-budget

# Generate interactive bundle analysis reports (.next/analyze/client.html)
npm run analyze
```

When a route exceeds its budget, CI prints the failing routes (actual vs budget kB) along with remediation guidance (`npm run analyze`, `next/dynamic` code splitting, or moving non-interactive code to Server Components).

#### 2. Lighthouse CI Quality Gate (`lighthouse-budget.json` & `lighthouserc.json`)

Critical user journeys — the **Landing Page (`/`)**, **Login (`/login` / `/api/auth/signin`)**, and **Mission Control (`/dashboard`)** — are continuously audited for Performance, Accessibility, and Best Practices against budgets stored in [`lighthouse-budget.json`](./lighthouse-budget.json) and collection settings in [`lighthouserc.json`](./lighthouserc.json).

- **Workflow Triggering (`.github/workflows/lighthouse.yml`)**: Runs on pull requests touching web/frontend code (`src/**`, `public/**`, config, or Lighthouse files) and **is skipped automatically for docs-only PRs**.
- **Failure & Artifacts**: The job fails when any score drops below `minScores`, writes results to `$GITHUB_STEP_SUMMARY`, and uploads full `.lighthouseci/` HTML/JSON reports as the `lighthouse-ci-reports` CI artifact.

```bash
# Run Lighthouse budget evaluation locally (uses .lighthouseci/manifest.json when present)
npm run lhci:audit

# Require live collected scores from headless Chrome (`npx @lhci/cli collect --config=lighthouserc.json`)
npm run lhci:audit -- --strict
```

#### 3. How to Adjust Budgets with Justification

Budgets exist to maintain blazing-fast page loads. If an intentional, impactful feature requires adjusting a route's budget in `bundle-budget.json` or `lighthouse-budget.json`, you **must** include a written justification in your pull request description:

1. **New Dependency / Component**: Name the newly introduced dependency or component and its bundle impact.
2. **Code Splitting & Lazy Loading**: Explain why dynamic imports (`next/dynamic`) or lighter alternative libraries could not reduce the footprint.
3. **Before & After Impact**: Provide the output table from `npm run check:bundle-budget` showing route sizes before and after the change.
4. **Maintainer Sign-Off**: Pull requests with budget increases require explicit maintainer review.

### Visual Regression Testing & Snapshot Baselines

SecureFlow uses Playwright visual comparison tests (`toHaveScreenshot`) to catch accidental layout breaks, overlapping tables, missing badges, or broken dark/light themes before merging.

#### Guaranteed Determinism

Visual regression tests (`e2e/visual-regression.spec.ts`) capture **Mission Control** (`/dashboard`), **Findings** (`/dashboard/findings`), **Defense Strategy** (`/dashboard/policies`), and **Vault Logs** (`/dashboard/audit`) in both **dark** and **light** themes under `e2e/__screenshots__/`. To avoid test flakiness and pixel jitter, runs execute with:

- **Standardized Viewport & Locale**: Fixed 1280×900 desktop viewport, `UTC` timezone, and `en-US` locale.
- **Frozen System & Mock Server Clock**: Both browser (`page.clock.setFixedTime`) and mock database seed data (`SECUREFLOW_FIXED_CLOCK_ISO=2026-01-15T12:00:00.000Z`) are pinned to the same UTC timestamp.
- **Disabled Animations**: Reduced motion emulation (`reducedMotion: "reduce"`) plus global CSS overrides disabling transitions, animations, and blinking carets.
- **Deterministic Themes**: Applied before page hydration via `localStorage("secureflow-theme")` and `emulateMedia({ colorScheme })`.
- **Font Settlement & Masked Dynamic Regions**: Pre-waited `document.fonts.ready`, stubbed external images, and masked `<time>`, `.time-ago`, avatars, and spinner indicators.
- **Strict Diff Threshold**: Snapshot assertions enforce `maxDiffPixelRatio: 0.02`.

#### Running Tests Locally

```bash
# Run visual regression suite against local server
npm run test:visual
```

#### Reviewing Diffs & Updating Compressed Baselines

When intentional UI changes or design updates alter dashboard layouts, regenerate and compress baseline screenshots so updated PNGs do not bloat repository size:

```bash
# 1. Regenerate Playwright baselines and compress PNGs via scripts/compress-screenshots.mjs
npm run test:visual:update

# 2. Verify the compressed baselines pass with 0 visual diff failures
npm run test:visual
```

Always inspect the updated images in `git diff e2e/__screenshots__/` before committing to ensure only intended visual changes are included. You can also run `npm run test:visual:compress` standalone to re-compress existing baseline PNGs, or dispatch the **Visual Regression Tests** GitHub Actions workflow with `update_snapshots: true` to download compressed Linux Chromium baselines cleanly as the `visual-regression-updated-baselines` artifact.

### Property-Based Testing (`fast-check`)

Core parsers, secret masking helpers, and matchers that process untrusted repository input (`diff.ts`, `secret-masking.ts`, `ignore-rules.ts`, and `fingerprint.ts`) are verified with `fast-check` property tests in [property-based.test.ts](./src/lib/armor/property-based.test.ts).

- **Kept fast for CI**: Properties use bounded generator sizes (`{ numRuns: 100 }`) so the entire suite completes in well under a second in CI.
- **Reproducing & Saving Counterexamples**: When `fast-check` shrinks a failing input, it prints `{ seed, path, counterexample }` along with `FAST_CHECK_SEED=<seed>`. Re-run the exact failing seed locally with `FAST_CHECK_SEED`, then add the minimal shrunk input as an explicit regression test inside `describe("Regression tests for discovered counterexamples ...")` in `src/lib/armor/property-based.test.ts` (and/or fix the root bug) so future runs always verify that edge case deterministically:

```bash
# Run property-based tests locally
npx vitest run src/lib/armor/property-based.test.ts

# Replay a specific failing seed reported by CI
FAST_CHECK_SEED=-196647454 npx vitest run src/lib/armor/property-based.test.ts
```

### 🧬 Mutation Testing (Stryker)

To ensure unit tests catch subtle security regressions in redaction rules, secret detection filters, and PR blocking logic (not just execute lines), SecureFlow runs [Stryker](https://stryker-mutator.io/) mutation testing via `@stryker-mutator/vitest-runner`.

- **Targeted Modules (`stryker.config.mjs` + `vitest.mutation.config.ts`)**: Scoped intentionally to security-critical scanner, secret masking, and blocking-decision modules so runs complete quickly (~5 minutes locally):
  - `src/lib/armor/secret-masking.ts`
  - `src/lib/armor/secret-verifier.ts`
  - `src/lib/armor/secret-entropy.ts`
  - `src/lib/armor/iq.ts`
  - `src/lib/scanner/breakglass-override.ts`
  - `src/lib/scanner/critical-verification.ts`
  - `src/lib/scanner/finding-dedup.ts`
  - `src/lib/scanner/ignore-config.ts`
- **Mutation Score Thresholds**: Configured in `stryker.config.mjs` as `high: 80`, `low: 70`, `break: 70` (CI fails if total mutation score drops below **70%**).
- **Running Locally**:

```bash
# Run Stryker mutation tests on targeted modules and generate reports
npm run test:mutation

# Inspect the generated interactive HTML report
open reports/mutation/mutation.html
```

- **Scheduled & Manual CI Execution**: [`.github/workflows/mutation-testing.yml`](./.github/workflows/mutation-testing.yml) runs weekly (Mondays at 03:00 UTC) and on demand via `workflow_dispatch`, posts a per-module score summary to the workflow summary, and uploads `reports/mutation/` as the `stryker-mutation-report` artifact (`14`-day retention).
- **Handling Surviving Mutants**: Prioritize adding targeted tests for any surviving mutant affecting secret redaction boundaries, entropy/length cutoffs, ignore/dedup matching, or blocking/override precedence. Remaining surviving mutants that are low-risk or equivalent include log/warning `StringLiteral` messages, redundant type guards already narrowed by callers, and live SDK/database fallback error paths mocked in unit suites (`ArmorIQService.getRiskTrend`, breaker unavailability branches).

### PR Comment & Check-Run Text Snapshots

PR summary comments and GitHub Check Run payloads are snapshot-tested across key workflow states (`clean scan`, all severities, `blocked`, `partial` with unscanned files, `skipped` by rule, `overridden`, and error/cancelled states) in [pr-comment-check-run.snapshots.test.ts](./src/lib/github/pr-comment-check-run.snapshots.test.ts), with reviewed snapshot files stored under `src/lib/github/__snapshots__/pr-comment-check-run/`.

#### Reviewing Snapshot Diffs

1. Whenever a snapshot assertion fails, inspect the line-by-line diff carefully before regenerating anything:
   - Verify required safety notices (override banner, partial-coverage warning, expired ignore rules, injection warnings) remain intact.
   - Confirm no raw secret values or unmasked code snippets appear in PR comments or check-run outputs.
   - Confirm output truncation guards keep payloads within GitHub's 65,536-byte comment limit and 65,535-character Check Run summary limit.
2. Only update snapshots for intentional formatting or copy changes:

```bash
# Run snapshot tests without updating (CI behavior)
npx vitest run src/lib/github/pr-comment-check-run.snapshots.test.ts

# Regenerate reviewed snapshot files after an intentional template change
npx vitest run -u src/lib/github/pr-comment-check-run.snapshots.test.ts
```

Review the resulting `git diff src/lib/github/__snapshots__/` before committing.

### Finding Fingerprint Stability

Finding fingerprints (`computeFingerprint` and `computeDynamicFingerprint`) tie findings across pushes, dismissals, and deduplication. Every deterministic rule fixture is snapshot-tested offline by `src/lib/rules/fingerprint-stability.test.ts` against `src/lib/rules/__snapshots__/fixture-fingerprints.snapshot.json`.

If a change intentionally modifies fingerprint outputs, follow the versioning, migration note, and snapshot regeneration workflow in [`docs/fingerprint-migrations.md`](docs/fingerprint-migrations.md).

#### CI Workflow & Diff Artifacts

Visual regression tests run automatically in CI via `.github/workflows/visual-regression.yml`:

- **Triggers**: Automatically on pull requests touching UI code (`src/app/**/*.tsx`, `src/components/**/*.tsx`, CSS/theme files, Playwright visual config/baselines), or manually via `workflow_dispatch`.
- **Failure Diff Artifacts**: When pixel differences exceed `maxDiffPixelRatio: 0.02`, the workflow writes a diff summary (`test-results/diff-report.md` and job step summary) and uploads `test-results/` (`*-diff.png`, `*-actual.png`, `*-expected.png`) and `playwright-report/` as the `visual-regression-diffs` artifact.

### Accessibility & Forced-Colors Testing (Windows High Contrast)

Dashboard UI changes must maintain **WCAG 2.1 AA** compliance across Mission Control (`/dashboard`), Breach Attempts (`/dashboard/findings`), Analytics (`/dashboard/analytics`), Defense Strategy (`/dashboard/policies`), and Vault Logs (`/dashboard/audit`):

- **Contrast & Theme Tokens**: Keep light/dark heist tokens (`--primary`, `--accent`, `--destructive`, `--muted-foreground`) at or above 4.5:1 contrast for normal text and avoid opacity drops or hardcoded white/dark-only classes that fail in the opposite color scheme.
- **Keyboard & Focus Management**: Preserve the `#main-content` skip-to-content link, visible `:focus-visible` outlines, accessible names on all icon buttons and form controls (matching visible label text per WCAG 2.5.3), and focus trapping + focus restoration in dialogs and the mobile navigation drawer.
- **Severity & Charts**: Always pair color indicators with visible text labels/icons (`SeverityBadge`), and keep semantic `<table>` summaries alongside Recharts visualizations.

SecureFlow supports `@media (forced-colors: active)` using CSS system colors (`Canvas`, `CanvasText`, `Highlight`, `HighlightText`, `ButtonText`, `GrayText`) so borders, focus indicators, severity/status badges, switches, and charts remain visible without custom colors or background images.

- **Browser DevTools (Manual Check)**:
  1. Start the dashboard locally (`npm run dev`).
  2. Open Chrome/Edge DevTools (`F12` or `Ctrl+Shift+I`) → **More tools** → **Rendering**.
  3. Set **Emulate CSS media feature `forced-colors`** to **`forced-colors: active`**.
  4. Verify Findings (`/dashboard/findings`), Policies (`/dashboard/policies`), Analytics (`/dashboard/analytics`), and Settings (`/dashboard/settings`) — confirm active tabs/links, switches, severity/status icons, chart axes/legends, and keyboard `Tab` focus outlines are all clearly visible.
- **Automated Playwright & Vitest Checks**:

```bash
# Run dashboard accessibility & forced-colors checks via Playwright
npm run test:a11y

# Run component/CSS forced-colors unit tests
npx vitest run src/components/ui/forced-colors.test.tsx
```

### 🔁 Running the Full Webhook-to-Dashboard E2E Test Locally

SecureFlow includes a full-stack Playwright end-to-end suite ([e2e/webhook-pr-pipeline.spec.ts](e2e/webhook-pr-pipeline.spec.ts)) backed by a real PostgreSQL test database and a deterministic local HTTP mock server for GitHub (Octokit) and Groq API calls. It tests:

- Rejection of `pull_request` webhooks with an invalid `X-Hub-Signature-256` signature (`401`).
- Ignoring unsupported webhook events (`200 Event not tracked`) with zero side effects.
- Full signed `pull_request` ingestion → scan execution → PostgreSQL persistence → sticky PR comment + GitHub Check Run creation → visibility on `/dashboard/findings`.

1. **Start a disposable PostgreSQL instance** (port `5432` with user `ci`, password `ci`, database `secureflow_e2e`):

```bash
docker run -d \
  --name secureflow-e2e-pg \
  -e POSTGRES_USER=ci \
  -e POSTGRES_PASSWORD=ci \
  -e POSTGRES_DB=secureflow_e2e \
  -p 5432:5432 \
  postgres:16-alpine
```

2. **Apply Prisma migrations to the test database**:

```bash
export DATABASE_URL="postgresql://ci:ci@localhost:5432/secureflow_e2e"
npx prisma generate
npx prisma migrate deploy
```

3. **Run the Playwright webhook pipeline E2E suite**:

```bash
npm run test:e2e:webhook-flow
```

All Octokit and Groq traffic is routed automatically to the local mock server started by the suite (`playwright.postgres.config.ts`), so no external network calls or live API keys are required. When finished, remove the container with `docker rm -f secureflow-e2e-pg`.

---

## 📁 Branch Naming Conventions

Always branch from `main` and use descriptive branch names following the format `<type>/<short-description>`:

```
<type>/<kebab-case-description>
```

### Branch Types

| Prefix      | Purpose                                    | Example                                          |
| :---------- | :----------------------------------------- | :----------------------------------------------- |
| `feat/`     | New features or capabilities               | `feat/cli-init-config`, `feat/dark-mode-toggle`  |
| `fix/`      | Bug fixes or issue resolutions             | `fix/findings-table-sort`, `fix/webhook-timeout` |
| `docs/`     | Documentation improvements                 | `docs/contributor-guide-difficulty-labels`       |
| `test/`     | Adding, updating, or fixing tests          | `test/cli-output-snapshot-tests`                 |
| `refactor/` | Code refactoring without behavioral change | `refactor/finding-card-components`               |
| `perf/`     | Performance optimizations                  | `perf/cache-finding-counts`                      |
| `ci/`       | CI/CD workflows and automation             | `ci/dependabot-npm-audit-workflow`               |
| `chore/`    | Tooling, dependencies, or maintenance      | `chore/update-prisma-v7`                         |

### Examples:

- ✅ `feat/cli-init-config`
- ✅ `fix/finding-status-filter-sync`
- ✅ `docs/contributor-guide-difficulty-labels`
- ❌ `my-changes` _(too vague)_
- ❌ `feat_cli` _(use hyphens and kebab-case)_
- ❌ `patch-1` _(not descriptive)_

---

## 📝 Commit Guidelines (Conventional Commits)

We enforce the [Conventional Commits](https://www.conventionalcommits.org/) specification for clear, readable git logs and automated changelog generation.

### Commit Format

```
<type>(<optional-scope>): <description>
```

- **Type**: Must be one of `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `ci`, `chore`, `build`, `ops`, `security`, `revert`.
- **Scope**: _(Optional)_ Must match an allowed module or domain scope configured in [`.github/conventional-commits.json`](.github/conventional-commits.json) (comma-separated scopes such as `feat(settings,pr): ...` are supported).
- **Breaking Changes**: Append `!` before `:` (for example `feat(api)!: ...`) when introducing a breaking change.
- **Description**: Use imperative, present tense ("add", not "added" or "adds") immediately after `: ` with at least 3 characters and no ending period.

### Pull Request Title Validation (CI)

Every Pull Request title is automatically validated in CI by [`.github/workflows/pr-title.yml`](.github/workflows/pr-title.yml) using `node scripts/validate-pr-title.mjs` and the single configuration file [`.github/conventional-commits.json`](.github/conventional-commits.json).

- **Same format as commits**: `<type>(<optional-scope>): <description>` (for example `feat(scanner): add paginated PR file lookup`).
- **Allowed types and scopes**: Managed centrally in [`.github/conventional-commits.json`](.github/conventional-commits.json). If you add a new domain/package scope, include it there in the same PR.
- **Dependabot exemption**: Automated Dependabot PRs (`dependabot[bot]` and `Bump <pkg> from <old> to <new>` / grouped update titles) are accepted automatically.
- **Local check**:
  ```bash
  PR_TITLE="feat(cli): add output flag" npm run lint:pr-title
  ```

### Threat Model & Security Checklist Gate (CI)

When a Pull Request modifies security-sensitive code paths (webhooks, queues, redaction/LLM prompts, SSRF defenses, policy trust anchors, or auth/RBAC/audit logs), [`.github/workflows/pr-security-checklist.yml`](.github/workflows/pr-security-checklist.yml) verifies that the matching items under `## Threat Model & Security Checklist` in the PR description are present and checked off.

- **Path-to-checklist mapping**: Managed centrally in [`.github/security-checklist.json`](.github/security-checklist.json).
- **Non-sensitive changes**: PRs that do not touch mapped sensitive paths pass automatically.
- **Forked PRs**: Handled without requiring repository secrets; missing items are reported in job logs and `$GITHUB_STEP_SUMMARY`, and explanatory PR comments are posted on non-fork PRs using the default `GITHUB_TOKEN`.
- **Local check**:
  ```bash
  CHANGED_FILES="src/lib/webhooks/signature.ts" PR_BODY="$(cat .github/PULL_REQUEST_TEMPLATE.md)" npm run lint:security-checklist
  ```

### Commit Types & Examples

| Type       | Description                                             | Example                                                          |
| :--------- | :------------------------------------------------------ | :--------------------------------------------------------------- |
| `feat`     | A new feature or enhancement                            | `feat(cli): add interactive secureflow init command`             |
| `fix`      | A bug fix                                               | `fix(findings): sync search and severity filter with URL params` |
| `docs`     | Documentation only changes                              | `docs: add difficulty labels and running instructions to guide`  |
| `style`    | Code formatting, whitespace, semi-colons                | `style: format severity theme with Prettier`                     |
| `refactor` | Code change that neither fixes a bug nor adds a feature | `refactor(scanner): modularize diff parser utilities`            |
| `perf`     | A code change that improves performance                 | `perf(audit): add in-memory caching for user filter queries`     |
| `test`     | Adding missing tests or correcting existing tests       | `test(cli): add output snapshot tests for plain text summary`    |
| `ci`       | Changes to CI configuration files and scripts           | `ci: add automated audit workflow for dependencies`              |
| `chore`    | Maintenance tasks, dependency updates, tooling          | `chore: update dependencies to latest patch versions`            |
| `security` | A security fix or vulnerability remediation             | `security: enforce HMAC verification on incoming webhooks`       |

---

## 🔄 Contribution Lifecycle & Issue Workflow

```
1. Browse Issues & Pick a Label (level1, level2, or level3)
   ↓
2. Comment on the Issue & Get Assigned
   ↓
3. Fork & Branch from main: git checkout -b feat/your-feature
   ↓
4. Make Changes & Write Tests
   ↓
5. Run Local Verifications (npm test, npm run lint, npm run typecheck)
   ↓
6. Add Changeset (if runtime behavior changed): npx changeset
   ↓
7. Commit with Conventional Commits: git commit -m "feat: ..."
   ↓
8. Push to Fork & Open Pull Request
   ↓
9. Pass CI Checks & Incorporate Reviewer Feedback
   ↓
10. Merge to main! 🎉
```

1. **Search existing issues** before creating a new one to prevent duplicate effort.
2. **Comment on the issue** you wish to work on before starting to ensure no someone else is already tackling it.
3. **Keep PRs focused**: Each PR should address a single issue or cohesive feature. Avoid bundling unrelated fixes together.

---

## ✅ Pull Request Process & Complete Checklist

### PR Verification Commands

Before submitting a PR, make sure the following checks pass cleanly on your branch:

```bash
# 1. Run all tests
npm test
npm run cli:test

# 2. Verify types
npm run typecheck
npm run cli:typecheck

# 3. Check linting and formatting
npm run lint
npm run format:check
PR_TITLE="feat(scope): describe change" npm run lint:pr-title

# 4. Verify database schema synchronization and migration safety (if touched schema.prisma or migrations)
npm run db:check-drift
npm run db:check-migration-safety

# 5. Check accessibility (if touched dashboard UI)
npm run test:a11y

# 6. Verify OpenAPI documentation (if added or modified HTTP API routes)
npm run lint:openapi
npm run verify:openapi

# 7. Add a changeset (if runtime or CLI behavior changed)
npx changeset
```

---

### PR Description Template

When opening a Pull Request, use the standard template below:

```markdown
## Description

<!-- Briefly describe what changes were made and why -->

## Type of Change

- [ ] 🟢 Bug fix (non-breaking change fixing an issue)
- [ ] 🟡 New feature (non-breaking change adding functionality)
- [ ] 🔴 Breaking change (fix or feature causing existing functionality to break)
- [ ] 📚 Documentation update
- [ ] 🧪 Test suite addition or enhancement

## Difficulty Level

- [ ] `level1` (Beginner)
- [ ] `level2` (Intermediate)
- [ ] `level3` (Advanced)

## How Has This Been Tested?

<!-- Describe the tests you ran to verify your changes -->

- [ ] Unit & integration tests pass (`npm test` and `npm run cli:test`)
- [ ] Type check passes (`npm run typecheck`)
- [ ] Lint & format check pass (`npm run lint` and `npm run format:check`)
- [ ] Tested manually locally (describe steps)

## Related Issues

<!-- Link the issue using GitHub syntax: Closes #123 -->

Closes #

## Checklist

- [ ] My code adheres to the style guidelines of this project
- [ ] I have performed a self-review of my own code
- [ ] I have commented my code where appropriate
- [ ] I have added tests demonstrating that my fix/feature works
- [ ] All new and existing tests pass locally
- [ ] Commits follow Conventional Commits format
- [ ] Added a changeset via `npx changeset` (if changing runtime or CLI behavior)
- [ ] Run `npm run db:check-drift` to verify Prisma schema and migration alignment
- [ ] Updated the Mermaid sequence, component, or ER diagrams in `docs/architecture.md` if modifying the webhook/scan pipeline or `prisma/schema.prisma`
```

---

### Interactive Checklist

- [ ] **Tests Added**: Every new feature or bug fix includes corresponding Vitest tests.
- [ ] **Zero Regressions**: Existing tests continue to pass without unexpected failures.
- [ ] **No Secrets Committed**: Never commit real API keys, tokens, or passwords to git.
- [ ] **Documentation Updated**: Relevant sections in `README.md`, `docs/`, or JSDocs are updated.
- [ ] **Architecture Diagrams Updated**: Update the Mermaid sequence, component, or ER diagrams in [`docs/architecture.md`](./docs/architecture.md) whenever modifying the scan/webhook pipeline or `prisma/schema.prisma`.
- [ ] **Changeset Created**: Changeset file exists in `.changeset/` for runtime changes.
- [ ] **Built-In Policy Checklist** _(if adding a built-in policy)_: Completed every item in the [Adding a Built-In Policy Checklist](./docs/adding-a-policy.md#pre-merge-checklist).

---

## 💻 Coding Standards

### TypeScript

- Always use explicit types; avoid `any`.
- Define clear interfaces and schemas (using Zod where runtime validation is required).
- Add JSDoc comments explaining parameters, return values, and failure modes for public functions.

```typescript
// ✅ Good: Typed interfaces and clear JSDoc
export interface RemediationOptions {
  findingId: string;
  provider?: "groq" | "ollama" | "vllm" | "openai";
  timeoutMs?: number;
}

/**
 * Generates an actionable remediation diff for a security finding.
 */
export async function generateRemediation(options: RemediationOptions): Promise<RemediationResult> {
  // Implementation...
}

// ❌ Bad: Untyped any and implicit returns
export async function generateRemediation(options: any) {
  // Implementation...
}
```

### BigInt Serialization & DTOs

Database columns like `Repository.githubId` and `PullRequest.githubId` are stored as PostgreSQL `BigInt` values, which `JSON.stringify()` and `NextResponse.json()` reject by design. **Never** monkey-patch `BigInt.prototype.toJSON`.

Instead, convert `BigInt` values explicitly at API route and Server Component boundaries using the helpers in [`src/lib/serialization/bigint.ts`](src/lib/serialization/bigint.ts):

- `serializeBigIntId(value)` — converts a single `bigint | number | string | null | undefined` to `string | null`.
- `serializeRepositoryDto(repo)` / `serializePullRequestDto(pr)` — maps Prisma records containing `githubId` into JSON-safe DTOs with string `githubId` fields while preserving `Date` values and other properties.
- `serializeBigInts(payload)` / `jsonWithBigInt(payload, init)` — recursively converts nested `bigint` values to strings when returning structured payloads from API routes.
- `assertNoRawBigInt(payload)` — test guard that throws if any raw `bigint` leaks into a serialized response.

```typescript
import { jsonWithBigInt, serializePullRequestDto } from "@/lib/serialization/bigint";

// In a Server Component:
const recentPRs = recentPRsRaw.map((pr) => serializePullRequestDto(pr));

// In a Next.js Route Handler:
return jsonWithBigInt({ pullRequests: recentPRs });
```

### ESLint & Prettier

- Run `npm run lint` to catch syntax and linting errors.
- Run `npm run format` to automatically format all TypeScript, JavaScript, JSON, and Markdown files.

---

<a id="adding-a-built-in-policy"></a>

## 🛡️ Adding a Built-In Policy

When adding a new built-in security policy template to `BUILT_IN_POLICIES` (`src/lib/policies/built-in.ts`), follow the end-to-end walkthrough and copy-paste Vitest template in **[docs/adding-a-policy.md](./docs/adding-a-policy.md)**, and verify every item in the **[Pre-Merge Checklist](./docs/adding-a-policy.md#pre-merge-checklist)** (definition, severity/action justification, remediation `guidance` + HTTPS `helpUrl`, `docs/policies/<slug>.md` entry, unit tests, and `npm run db:seed` / Defense Strategy dashboard check).

---

## 📚 Documentation Standards

- Keep explanations concise, practical, and beginner-friendly.
- Include code examples, expected output, and CLI flags for complex features.
- Update `README.md` and related documents in `docs/` whenever introducing new flags, configuration options, or commands.
- Ensure all markdown links are valid and point to existing files or anchors.
- **Automated Link Checking (CI)**: [`.github/workflows/docs-links.yml`](.github/workflows/docs-links.yml) runs automatically whenever markdown files (`**/*.md`) change, validating internal and external links in `README.md` and `docs/` via `node scripts/check-docs-links.mjs`:
  - Broken **internal** file paths or `#anchor` links fail the check.
  - **External** URLs retry transient failures and timeouts (`retries`, `timeoutMs`), then report persistent failures as non-blocking warnings so flaky third-party hosts do not repeatedly block merges.
  - **Ignore configuration**: Flaky or placeholder hosts and non-HTTP schemes are configured in [`.github/link-check-ignore.json`](.github/link-check-ignore.json) (`ignoreHosts`, `ignorePatterns`, `external`). Add known anti-bot or placeholder hosts there with justification.
  - Run locally before pushing:
    ```bash
    npm run lint:docs-links       # fast offline check (internal links & anchors)
    npm run lint:docs-links:all   # check internal + external links
    ```

---

## 🏛️ Architecture Decision Records (ADRs)

SecureFlow records major architectural choices in [`docs/adr/`](./docs/adr/index.md) so contributors understand _why_ subsystems (queues, LLM providers, database, authentication) are structured the way they are.

### When to Add an ADR

Open an ADR in the same PR (or a design PR ahead of implementation) whenever your change introduces or alters:

- **Queueing, worker topology, or reliability semantics** (e.g., new BullMQ queues, lock/DLQ mechanics, execution models).
- **AI / LLM orchestration or external provider boundaries** (e.g., new inference SDKs, model routing, prompt/guardrail boundaries).
- **Persistence, schema patterns, or encryption/audit invariants** (e.g., storage backends, index/sharding strategies, audit chaining).
- **Authentication, authorization, or security trust boundaries** (e.g., session models, OAuth/token flows, webhook verification).
- **Cross-cutting public protocols or build/deployment targets** (e.g., breaking API versioning, runtime target requirements).

Routine bug fixes, UI tweaks, copy updates, and localized test additions do **not** require an ADR.

### How to Create One

1. Copy [`docs/adr/template.md`](./docs/adr/template.md) to `docs/adr/NNNN-short-kebab-title.md` using the next sequential number.
2. Fill in **Context**, **Decision**, **Alternatives Considered**, **Consequences** (both positive and trade-offs), and **Related Files & References**.
3. Add a row to the table in [`docs/adr/index.md`](./docs/adr/index.md) and register the page in [`docs/.vitepress/config.ts`](./docs/.vitepress/config.ts).
4. Validate links and docs build locally with `npm run docs:build && npm run lint:docs-links`.

---

## 🌐 Adding a New Language (i18n)

SecureFlow stores localized UI copy in JSON catalogs under `messages/` (`messages/en.json`, `messages/hi.json`, `messages/es.json`), powered by our App Router i18n helpers (`src/lib/i18n/` and `src/components/i18n-provider.tsx`).

1. **Create a new catalog**: Copy `messages/en.json` to `messages/<locale>.json` (for example `messages/fr.json`) and translate every string value.
2. **Preserve placeholders, severity names, and policy IDs**: Keep `{placeholder}` variable names identical to `en.json`, and do not translate severity identifiers (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) or policy template IDs/slugs.
3. **Register the locale**:
   - Add the locale code to `SUPPORTED_LOCALES` and its native display label to `LOCALE_LABELS` in `src/lib/i18n/config.ts`.
   - Import and register the JSON catalog in `MESSAGES` inside `src/lib/i18n/messages.ts`.
   - Keep the heist terminology consistent with `docs/blueprint.md`.
4. **Verify translation parity**:
   ```bash
   npm run lint:i18n
   npx vitest run src/lib/i18n/messages.test.ts
   ```
   Both checks fail if any translation catalog is missing keys or placeholders present in `messages/en.json`. Missing keys at runtime fall back to English (`en`).

---

## 🛡️ Database Migrations, Schema Drift & Expand-and-Contract

Database migrations in production run against live databases during rolling zero-downtime deployments. Unmigrated `prisma/schema.prisma` changes cause schema drift at deploy time, and unsafe DDL operations (such as `DROP TABLE`, `DROP COLUMN`, `ALTER COLUMN ... TYPE`, or renames) can destroy data or break running application instances that still expect the old schema.

SecureFlow enforces two automated checks in the CI `prisma-drift-check` job:

1. **Schema drift detection (`npm run db:check-drift`)**: Runs `prisma migrate diff --from-migrations prisma/migrations --to-schema prisma/schema.prisma --exit-code` against a throwaway PostgreSQL 16 service and shadow database (`SHADOW_DATABASE_URL` in `prisma.config.ts`). If you modify `prisma/schema.prisma`, generate and commit the migration via `npx prisma migrate dev --name <change>` or CI will fail.
2. **Destructive DDL check (`npm run db:check-migration-safety`)**: Flags `DROP TABLE`, `DROP COLUMN`, `ALTER COLUMN ... TYPE` / `SET DATA TYPE`, and renames in new or modified migration files unless an explicit allow marker comment is included.

### 🔄 The Expand-and-Contract Pattern

Whenever modifying or removing schema elements, use the **Expand-and-Contract** pattern across distinct PRs/releases:

1. **Phase 1: Expand**
   - Add the new column or table as optional or with a default value.
   - Keep the old column intact.
2. **Phase 2: Dual-Write / Migrate Data**
   - Update application code to write to both the old and new columns.
   - Run a background script or worker to backfill existing records.
3. **Phase 3: Switch Reads**
   - Update application code to read exclusively from the new column.
   - The old column is now unreferenced by any running code.
4. **Phase 4: Contract**
   - Safely drop or rename the obsolete column or table in a new migration.

### ✍️ Approving Destructive Migrations in CI

If a destructive migration is genuinely intentional and safe (for example, deprecation after the contract phase has completed), you must include an explicit marker comment with a reason directly in the migration SQL file:

```sql
-- @secureflow-allow-destructive: Dropping deprecated legacy_token column after Phase 3 completion.
ALTER TABLE "User" DROP COLUMN "legacy_token";
```

Acceptable comment marker formats:

- `-- @secureflow-allow-destructive: <Reason>`
- `-- @allow-destructive: <Reason>`
- `/* @secureflow-allow-destructive: <Reason> */`
- `/* @allow-destructive: <Reason> */`

Unmarked destructive statements will fail CI. For full details, see [docs/safe-migrations.md](./docs/safe-migrations.md).

---

## 📜 Dependency License Allowlist & Exceptions

CI enforces production dependency license compliance via `npm run check:licenses` (implemented in [scripts/check-dependency-licenses.ts](./scripts/check-dependency-licenses.ts) and wired into `.github/workflows/ci.yml` and `.github/workflows/dependency-audit.yml`). Every production package in `package-lock.json` is listed in CI output and verified against the SPDX allowlist in [`.github/license-policy.json`](./.github/license-policy.json). Disallowed or unknown licenses fail the build.

### Approved Production SPDX Licenses

- `MIT`
- `Apache-2.0`
- `ISC`
- `BSD-2-Clause`
- `BSD-3-Clause`
- `BSD`
- `0BSD`
- `BlueOak-1.0.0`
- `Python-2.0`
- `CC0-1.0`
- `CC-BY-4.0`
- `Unlicense`

Compound SPDX expressions (e.g., `(MIT OR Apache-2.0)` or `(MIT AND BSD-3-Clause)`) are evaluated deterministically: `OR` succeeds if at least one branch is allowlisted, while `AND` succeeds only when all branches are allowlisted.

### Recording Exceptions

When a legitimate transitive dependency uses a license outside the allowlist (or an unparseable legacy `SEE LICENSE IN ...` / URL field), document it under `exceptions` in [`.github/license-policy.json`](./.github/license-policy.json) with:

- `package`: exact package name or prefix wildcard (e.g., `@img/sharp-libvips-*`)
- `license`: exact expected license string (if omitted, `reason` must still explain the exception)
- `reason`: clear justification (minimum 15 characters) explaining why the dependency is safe to ship and why it is scoped/runtime-compatible

Exceptions without a valid `reason` fail the CI check immediately.

---

## 📦 Changelog (Changesets)

SecureFlow uses [Changesets](https://github.com/changesets/changesets) to manage versioning and maintain [`CHANGELOG.md`](./CHANGELOG.md) across releases.

If your PR introduces a new feature, fixes a bug, updates database migrations, or changes CLI behavior, create a changeset before opening your PR:

```bash
npx changeset
```

Follow the interactive prompts to choose the change severity (`patch`, `minor`, `major`) and enter a clear description of what changed. Commit the generated markdown file in `.changeset/`.

### Automated GitHub Releases from Changesets

GitHub Releases are generated automatically from Changesets entries rather than written by hand:

1. **Changeset Collection & Ordering**: [`scripts/generate-release-notes.ts`](./scripts/generate-release-notes.ts) extracts entries for the released version from consumed `.changeset/*.md` files and the package's `CHANGELOG.md`, formatting sections in priority order:
   - **Breaking Changes** (`major` changeset bumps and any entry containing `BREAKING CHANGE:` / `feat!:` / `fix!:`) are **always listed first**.
   - **Features & Minor Changes** (`minor` bumps)
   - **Bug Fixes & Patch Changes** (`patch` bumps)
   - **Dependency Updates** & full git `compare/<previous-tag>...<tag>` link
2. **Automated Release Publishing**:
   - On `main`, the `release` job in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) runs `changesets/action` and publishes/updates GitHub Release notes for every published package via `--publish`.
   - On version tag pushes (`v*`, `cli-v*`, `secureflow-cli@*`, `@secureflow/*`, `secureflow@*`) or manual `workflow_dispatch`, [`.github/workflows/release.yml`](./.github/workflows/release.yml) generates notes for the tag and creates or updates the GitHub Release idempotently.
3. **Idempotent Tag Re-runs**: Publishing uses `gh release view <tag>` followed by `gh release edit` (if the release already exists) or `gh release create --verify-tag` (if missing), so re-running the workflow or `workflow_dispatch` for any existing tag updates the release notes safely without failing.
4. **Local Preview**: Preview release notes for any existing tag locally before re-running CI:

   ```bash
   npm run release:notes -- --tag secureflow-cli@3.27.0
   ```
   
#### CLI Publishing & Provenance Policy

Official releases of `secureflow-cli` are published exclusively via `.github/workflows/publish-cli.yml` using the `npm-publish` trusted environment and GitHub OIDC (`--provenance`). Direct local publishes are blocked by `packages/cli/scripts/check-publish-provenance.mjs` (and `publishConfig.provenance: true`) unless explicitly flagged as unsigned (`SECUREFLOW_ALLOW_UNSIGNED_PUBLISH=1 npm publish --provenance=false`). See [docs/cli-provenance.md](./docs/cli-provenance.md) for consumer verification steps.

---

## 📁 Folder Structure Explained

```
SecureFlow/
├── docs/                       # Technical architecture & setup guides
├── e2e/                        # Playwright E2E and accessibility test suites
├── packages/                   # npm workspace packages
│   ├── api-client/             # Typed API client generated from openapi.yaml
│   └── cli/                    # SecureFlow CLI workspace (secureflow-cli)
│       ├── src/                # CLI source code
│       │   ├── lib/            # TUI formatters, API client, local mode
│       │   ├── mcp/            # Model Context Protocol server tools
│       │   ├── git.ts          # Git diff & staged file utilities
│       │   ├── scanner.ts      # Secret & vulnerability detection rules
│       │   └── index.ts        # CLI entry point (secureflow executable)
│       └── package.json        # CLI package manifest
├── prisma/                     # Database schema, migrations, and seeds
│   ├── schema.prisma           # Prisma data models
│   └── migrations/             # Applied SQL migrations
├── public/                     # Static assets, fonts, icons
├── scripts/                    # Maintenance, audit chain, and verification scripts
├── src/                        # Next.js App Router source
│   ├── ai/                     # LLM orchestration, model config, Genkit flows
│   ├── app/                    # Next.js pages, layouts, and API route handlers
│   │   ├── api/                # REST endpoints and GitHub webhook receiver
│   │   ├── dashboard/          # Mission Control dashboard pages
│   │   └── login/              # Authentication and login views
│   ├── components/             # Reusable UI components & React hooks
│   └── lib/                    # Core business logic, queues, security armor
└── package.json                # Root package manifest & workspace config
```

---

## 💡 Tips for First-Time Contributors

1. **Start with a `level1` issue**: Search for issues tagged with `level1` or `good first issue` to make your first contribution smoothly.
2. **Use Mock Mode**: You don't need real API keys or databases to work on the UI. Set `NEXT_PUBLIC_MOCK_AUTH=true` and run `npm run dev`.
3. **Run tests early and often**: Run `npx vitest <your-file>.test.ts` while coding to get instant feedback in watch mode.
4. **Ask questions**: If an issue description is ambiguous or you're unsure about the architectural direction, leave a comment on the issue. Maintainers and community members are happy to help!
5. **Keep commits clean**: Use Conventional Commits (`feat:`, `fix:`, `docs:`) so release notes stay clear and organized.

---

## ❓ FAQ for Contributors

**Do I need a Groq API key or GitHub App to run tests?**  
No. All automated unit and integration tests run with mock adapters and synthetic keys (`GROQ_API_KEY=test-key`). You can run `npm test` and `npm run cli:test` immediately after `npm install`.

**How long does PR review typically take?**  
Maintainers aim to review pull requests within 2 to 4 business days. High-quality PRs with tests and passing CI checks are reviewed fastest!

**What should I do if CI fails on formatting?**  
Simply run `npm run format` locally, commit the changes, and push.

**Can I work on multiple issues simultaneously?**  
We recommend focusing on one issue at a time so PRs remain small, fast to review, and easy to merge without merge conflicts.

---

## 🙏 Thank You

Every contribution — whether it's fixing a typo, improving accessibility, adding a CLI flag, or architecting a new security analysis flow — makes SecureFlow better for developers and security teams around the world.

**Happy hacking, and welcome to the crew! 🚀**

---

<div align="center">

**Made with ❤️ by the SecureFlow Community**

[Report a Bug](https://github.com/GauravKarakoti/SecureFlow/issues) · [Request a Feature](https://github.com/GauravKarakoti/SecureFlow/issues) · [Browse Issues](https://github.com/GauravKarakoti/SecureFlow/issues)

</div>
