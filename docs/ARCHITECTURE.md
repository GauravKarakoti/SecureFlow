# SecureFlow Architecture & Contributor Guide

This document provides a comprehensive technical overview of SecureFlow's architecture: how the **CLI**, **GitHub Action**, **Dashboard**, and **AI Layer** fit together, along with an end-to-end data flow diagram and step-by-step instructions for extending the system.

Every module, class, function, and database table name documented here matches the production codebase so new and existing contributors can navigate and search directly. For the _why_ behind our foundational choices (BullMQ/Redis workers, Genkit LLM orchestration, PostgreSQL + Prisma, Auth.js OAuth/RBAC), see the **[Architecture Decision Records](./adr/index.md)**.

---

## Table of Contents

- [MVP: Review one GitHub pull request](#mvp-review-one-github-pull-request)
- [1. System Topology & Component Responsibilities](#1-system-topology--component-responsibilities)
  - [1.1 SecureFlow CLI (`packages/cli/`)](#11-secureflow-cli-packagescli)
  - [1.2 GitHub Actions CI Integration](#12-github-actions-ci-integration)
  - [1.3 Ingestion & Background Worker Pipeline](#13-ingestion--background-worker-pipeline)
  - [1.4 Multi-Stage Scanning & Rules Engine](#14-multi-stage-scanning--rules-engine)
  - [1.5 AI Reasoning & Remediation Layer](#15-ai-reasoning--remediation-layer)
  - [1.6 Policy & Gate Enforcement](#16-policy--gate-enforcement)
  - [1.7 Mission Control Dashboard](#17-mission-control-dashboard)
  - [1.8 Persistence Layer (PostgreSQL & Prisma)](#18-persistence-layer-postgresql--prisma)
- [2. End-to-End Data Flow: From Scan to Dashboard](#2-end-to-end-data-flow-from-scan-to-dashboard)
- [3. Pull Request Webhook Lifecycle](#3-pull-request-webhook-lifecycle)
- [4. Sequence Diagram: Webhook to PR Comment & Check Run](#4-sequence-diagram-webhook-to-pr-comment--check-run)
- [5. Contributor Extension Guide](#5-contributor-extension-guide)
  - [5.1 Where to Add a New Security Rule](#51-where-to-add-a-new-security-rule)
  - [5.2 Where to Add a New AI Provider](#52-where-to-add-a-new-ai-provider)
  - [5.3 Where to Add a New Dashboard Page](#53-where-to-add-a-new-dashboard-page)
- [6. Failure Paths, Dead-Letter Queues (DLQ) & Circuit Breakers](#6-failure-paths-dead-letter-queues-dlq--circuit-breakers)
  - [6.1 Failure Path Matrix](#61-failure-path-matrix)
  - [6.2 Failure Routing Topology](#62-failure-routing-topology)
  - [6.3 Key Failure Controls](#63-key-failure-controls)
- [7. PostgreSQL Data Model (Prisma Schema)](#7-postgresql-data-model-prisma-schema)
- [8. Key Source File Directory](#8-key-source-file-directory)

---

## MVP: Review one GitHub pull request

The MVP described here is a **subset of the existing product**: a maintainer can review a security finding on a pull request and check the author's revision before merging. Local CLI scans, the standalone GitHub Action, non-GitHub integrations, and organization-wide reporting are outside this scope, not missing features.

1. **Connect.** The maintainer signs in with GitHub through [Auth.js](../src/auth.config.ts) and gives the SecureFlow GitHub App access to the repository. Sign-in identifies the dashboard user; the app installation authorizes repository operations.
2. **Scan.** Opening or updating a pull request triggers a signed webhook. The Next.js handler verifies the delivery and normally enqueues it in BullMQ (Redis). A [background worker](../src/lib/queue/worker.ts) processes the scan outside the webhook request, so GitHub need not wait for analysis.
3. **Review.** The scanner checks the diff for secrets and other findings, masks detected secrets before model analysis, and evaluates the policy gate. The AI layer uses [Genkit and a configurable provider](../src/ai/genkit.ts), such as Groq. The service records results through Prisma in PostgreSQL and reports back through GitHub's check runs and PR comments.
4. **Verify.** The maintainer checks the finding, requests a correction, and reviews the check for the new commit after the author pushes it. In the Next.js/React dashboard, `/dashboard/repositories` lists repositories, `/dashboard/pull-requests/[id]` shows an individual PR, and `/dashboard/findings` lists findings for review.

```mermaid
flowchart LR
    GH[GitHub PR] -->|Signed webhook| API[Next.js handler]
    API --> Q[BullMQ / Redis] --> W[Scan worker]
    W <-->|Masked input and analysis| AI[AI provider]
    W -->|Check and comment| GH
    W -->|Prisma| DB[(PostgreSQL)]
    DB --> UI[Next.js dashboard]
```

**Core data.** In the [Prisma schema](../prisma/schema.prisma), a user's `Repository` has many `PullRequest` records. Each PR can have multiple `ScanResult` records, so a rescan need not overwrite the previous verdict. Each result stores a policy decision, an optional head commit SHA, and zero or more `Finding` records with severity and file location. A `ScanJob` tracks processing status separately from the security verdict.

**Core HTTP entry points:**

- [`POST /api/repositories/sync`](../src/app/api/repositories/sync/route.ts) synchronizes repository information for the signed-in user; it does not install the GitHub App.
- [`POST /api/webhooks/github`](../src/app/api/webhooks/github/route.ts) accepts signed GitHub events and dispatches eligible PRs for scanning.
- [`GET /api/findings`](../src/app/api/findings/route.ts) returns a paginated list scoped to the caller's repositories, with filters such as severity and repository ID.

**Sponsor tools and credits.** None of the candidates listed in [issue #2220](https://github.com/GauravKarakoti/SecureFlow/issues/2220) is a documented dependency or planned integration for this workflow. The existing provider and library acknowledgments are in the [project credits](../README.md#-ai-assistance--third-party-credits).

## 1. System Topology & Component Responsibilities

SecureFlow provides end-to-end application and supply-chain security across the developer lifecycle, spanning pre-commit git hooks, CI/CD pipelines, automated pull request audits, and centralized web management.

### Component Architecture Diagram

The diagram below shows how the core runtime components—**Next.js**, **Octokit**, **ArmorIQ**, **Groq**, **Genkit**, and **Prisma**—interact across webhook ingestion, scanning, policy evaluation, GitHub feedback, and dashboard persistence:

```mermaid
flowchart TB
    subgraph External["External Platforms & AI"]
        GH["GitHub Platform\n(Webhooks, PR Diffs, Checks, Reviews, SARIF)"]
        GroqAPI["Groq LLM API / Local Providers\n(Ollama, vLLM, OpenAI-compatible)"]
        ArmorIQCloud["ArmorIQ Cloud\n(Cryptographic Intent Proof - Optional)"]
    end

    subgraph NextApp["Next.js App & API Runtime"]
        WebhookHandler["Webhook Route\n(src/app/api/webhooks/github/route.ts)"]
        DashboardUI["Mission Control Dashboard\n(src/app/dashboard/*)"]
        RestAPIs["REST & Action APIs\n(src/app/api/*)"]
    end

    subgraph QueueInfra["Queue & Coordination"]
        Redis["Redis\n(BullMQ github-webhooks, Dedup, Locks, Circuit State)"]
        Worker["Background Scan Worker\n(src/lib/queue/worker.ts)"]
    end

    subgraph CoreEngines["Scanning, AI & Policy Engines"]
        OctokitClient["Octokit GitHub App Client\n(ThrottledOctokit & sticky-comment / check-run)"]
        ArmorScanner["ArmorIQScanner & Deterministic Rules\n(src/lib/armor/scanner.ts & src/lib/rules/*)"]
        ArmorPolicy["ArmorIQPolicyEngine & ArmorIQService\n(src/lib/armor/iq.ts)"]
        GenkitLayer["Genkit AI Flows & Resilience\n(src/ai/genkit.ts, src/ai/flows/*, src/ai/resilience.ts)"]
    end

    subgraph DataLayer["Persistence Layer"]
        PrismaORM["Prisma ORM Client\n(src/lib/prisma.ts & prisma/schema.prisma)"]
        Postgres[("PostgreSQL Database")]
    end

    GH -->|"Signed webhook POST"| WebhookHandler
    WebhookHandler -->|"Rate limit, dedup & enqueue"| Redis
    WebhookHandler -->|"WebhookDelivery & ScanJob"| PrismaORM

    Redis -->|"Claim job & PR lock"| Worker
    Worker <-->|"Fetch diffs, post pending/final comments, check runs & reviews"| OctokitClient
    OctokitClient <-->|"GitHub REST API (with throttling/retry)"| GH

    Worker -->|"Precheck, secret masking & diff chunks"| ArmorScanner
    ArmorScanner -->|"Chat completions (fallback chain)"| GroqAPI
    Worker -->|"Findings + context"| GenkitLayer
    GenkitLayer -->|"Explanations & verified patch diffs"| GroqAPI

    ArmorScanner -->|"Aggregated & redacted findings"| ArmorPolicy
    Worker -->|"Evaluate findings vs base-branch gate config"| ArmorPolicy
    ArmorPolicy -.->|"Intent verification & enforcement logs"| ArmorIQCloud

    Worker -->|"Persist ScanResult, Finding, Policy & AuditLog"| PrismaORM
    DashboardUI -->|"Server components & queries"| PrismaORM
    RestAPIs -->|"CLI / UI reads & writes"| PrismaORM
    PrismaORM <-->|"SQL queries"| Postgres
```

### 1.1 SecureFlow CLI (`packages/cli/`)

The **SecureFlow CLI** (`packages/cli/src/index.ts`) is a standalone command-line security scanner designed for developer machines and local pre-commit hooks:

- **Local Pre-Commit Guard**: Runs against staged git changes (`git diff --cached`) before commits are finalized, blocking exposed credentials with exit code `1`.
- **Ignore Management**: Evaluates `.secureflowignore` and default exclude lists (`packages/cli/src/ignore.ts`).
- **Scan Caching**: Persists scan results in `.secureflow/cache` by content hash and ruleset version (`packages/cli/src/cache.ts`).
- **Threat Intel MCP Server**: Hosts a Model Context Protocol (MCP) server over stdio for IDE agents (`packages/cli/src/mcp/index.ts`).
- **Air-Gapped Local Mode**: Supports offline execution via `--local`, `--ollama`, or `--vllm` without external uploads (`packages/cli/src/lib/local-mode.ts`).
- **Quality Gates & Exit Codes**: Implements `--fail-on <severity>` quality gates and configurable verbosity (`--quiet`, `--verbose`).

### 1.2 GitHub Actions CI Integration

SecureFlow runs natively inside GitHub Actions workflows (`.github/workflows/`):

- **Pull Request & Push Validation**: Scans changed files in pull request or push events via `npx secureflow-cli`.
- **Quality Gate Enforcement**: Fails CI jobs when vulnerabilities meet or exceed thresholds (e.g. `--fail-on high`).
- **SARIF Code Scanning Export**: Emits standard SARIF reports (`--format sarif -o results.sarif`) uploaded via `@github/codeql-action/upload-sarif` to the GitHub Security tab.
- **Job Summary Reporting**: Publishes execution metrics to `$GITHUB_STEP_SUMMARY`.

### 1.3 Ingestion & Background Worker Pipeline

SecureFlow's backend processes pull requests asynchronously through an event-driven queue:

- **Webhook Ingestion**: Next.js route handler (`src/app/api/webhooks/github/route.ts`) receives deliveries, verifies HMAC SHA-256 signatures with secret rotation (`src/lib/github/webhook-verification.ts`), deduplicates delivery IDs in Redis (`src/lib/github/webhook-dedup.ts`), and pushes jobs to BullMQ.
- **Fair Queue Scheduling**: `FairQueueScheduler` (`src/lib/queue/fair-scheduler.ts`) enforces round-robin processing across active installations to prevent monorepo bursts from starving smaller repositories.
- **Distributed Worker**: Background workers (`src/lib/queue/worker.ts`) claim jobs, acquire lease-renewed distributed locks per PR (`src/lib/queue/lock.ts`), fetch diffs, and coordinate scanning.

### 1.4 Multi-Stage Scanning & Rules Engine

Scanning combines high-speed deterministic pattern matching with contextual AI verification:

- **Deterministic Pre-Check**: Regex families and Shannon entropy analysis detect known secrets (AWS keys, GitHub tokens, PEM keys) in `src/lib/armor/secret-detector.ts` and `src/lib/armor/precheck.ts`.
- **Workflow Security Rules**: Inspects GitHub Actions workflows (`.github/workflows/*.yml`) for unpinned actions, script injection risks, and excessive permissions (`src/lib/rules/workflow-rules.ts`).
- **Dependency Rules**: Scans package manifests (`package.json`, `requirements.txt`, `go.mod`) for risky or vulnerable packages (`src/lib/rules/dependency-rules.ts`).
- **IaC Rules**: Validates Dockerfile, Kubernetes, Terraform, and Helm configurations (`src/lib/rules/iac-rules.ts`).
- **Ingress Masking**: Redacts sensitive strings prior to LLM dispatch (`src/lib/armor/secret-masking.ts`).

### 1.5 AI Reasoning & Remediation Layer

- **LLM Scanning**: `ArmorIQScanner` (`src/lib/armor/scanner.ts`) batches diffs to Groq (`openai/gpt-oss-20b`) or local providers (Ollama, vLLM).
- **Explanation & Patch Generation**: Genkit flows produce developer-friendly explanations and unified diff patches (`src/ai/flows/developer-receives-ai-security-explanations.ts`, `src/ai/flows/generate-remediation-patch.ts`).
- **Pre-Flight Patch Verification**: Automatically verifies generated patches against an isolated temporary copy of the target file (`src/lib/patch/patch-verifier.ts`), checking clean application and language syntax before presenting ready fixes.
- **Resilience & Circuit Breakers**: `CircuitBreaker` (`src/ai/resilience.ts`) tracks provider errors in Redis and falls back across secondary model chains (`SCAN_FALLBACK_MODELS`).

### 1.6 Policy & Gate Enforcement

- **Base-Branch Trust Anchor**: Gate configurations (`.secureflow.yml`, `gate.yaml`) are loaded strictly from the target repository's **base branch** (`src/lib/scanner/gate-config.ts`), preventing PR authors from altering enforcement thresholds.
- **IQEngine**: Evaluates active findings against gate thresholds, producing policy verdicts (`PASS`, `REVIEW`, `BLOCK`) in `src/lib/armor/iq.ts`.
- **Triage Suppression**: Reconciles findings against maintainer dismissals in PostgreSQL (`FindingTriage`), filtering out accepted risks and false positives via deterministic SHA-256 fingerprints (`src/lib/armor/fingerprint.ts`).

### 1.7 Mission Control Dashboard

The web dashboard is built using **Next.js App Router** and Tailwind CSS:

- **Mission Control Overview**: Central command center showing repository posture, recent scans, risk scores, and quick metrics (`src/app/dashboard/page.tsx`).
- **Findings & Breach Attempts**: Comprehensive list of detected vulnerabilities with severity filtering, triage actions, and dismissal workflows (`src/app/dashboard/findings/page.tsx`).
- **Remediation Interface**: Interactive side-by-side patch diff viewer and one-click fix generator (`src/app/dashboard/findings/[id]/remediation/page.tsx`).
- **Defense Strategy Policies**: Manage organizational policy templates and user toggles (`src/app/dashboard/policies/page.tsx`).
- **Vault Audit Logs**: Cryptographically verifiable audit ledger tracking every scan, policy change, and triage action (`src/app/dashboard/audit/page.tsx`).
- **Command Palette**: Keyboard-navigable quick switcher (`Ctrl+K` or `Cmd+K`) defined in `src/components/command-palette.tsx`.

### 1.8 Persistence Layer (PostgreSQL & Prisma)

Managed by **Prisma ORM** (`prisma/schema.prisma`):

- **Repositories & PRs**: `Repository`, `PullRequest`, `WebhookEvent`.
- **Scan Telemetry**: `ScanResult`, `Finding`, `RemediationPatch`, `FindingTriage`.
- **Security Policies**: `PolicyTemplate`, `UserPolicyToggle`.
- **Audit Ledger**: `AuditLog`, `AuditEventLedger`.

---

## 2. End-to-End Data Flow: From Scan to Dashboard

The Mermaid diagram below visualizes how security scans originate (CLI, GitHub Action, or Webhook), pass through parsing and AI evaluation, trigger GitHub feedback, persist to PostgreSQL, and render on the Mission Control Dashboard:

```mermaid
flowchart TD
    subgraph TriggerLayer["1. Trigger & Ingestion Layer"]
        Developer["Developer Workstation"]
        HuskyHook["Git Pre-Commit Hook\n(.husky/pre-commit)"]
        CLI["SecureFlow CLI\n(packages/cli/src/index.ts)"]
        GH_Action["GitHub Actions Workflow\n(npx secureflow-cli)"]
        GH_PR["GitHub Pull Request Event\n(pull_request)"]
        WebhookRoute["Webhook Route Handler\n(src/app/api/webhooks/github/route.ts)"]
    end

    subgraph QueueLayer["2. Queue & Fair Scheduling Layer"]
        BullMQ["BullMQ Redis Queue\n(github-webhooks)"]
        FairScheduler["FairQueueScheduler\n(src/lib/queue/fair-scheduler.ts)"]
        PRLock["Redis Distributed Lock\n(pr-scan:repo:pr)"]
        Worker["Background Queue Worker\n(src/lib/queue/worker.ts)"]
    end

    subgraph ScannerLayer["3. Multi-Stage Scanning & Rules Engine"]
        Precheck["Deterministic Secret Precheck\n(src/lib/armor/precheck.ts)"]
        WorkflowRules["Workflow Security Rules\n(src/lib/rules/workflow-rules.ts)"]
        DepRules["Dependency Security Rules\n(src/lib/rules/dependency-rules.ts)"]
        IaCRules["IaC Security Rules\n(src/lib/rules/iac-rules.ts)"]
        Masking["Secret Redaction & Masking\n(src/lib/armor/secret-masking.ts)"]
        ArmorScanner["ArmorIQ Core Scanner\n(src/lib/armor/scanner.ts)"]
    end

    subgraph AILayer["4. AI Reasoning & Remediation Layer"]
        AI_Config["AI Provider Router\n(src/ai/model-config.ts)"]
        AI_Breaker["Circuit Breaker & Fallback Chain\n(src/ai/resilience.ts)"]
        AI_Providers["Inference Engines\n(Groq, Ollama, vLLM, OpenAI)"]
        AI_Flows["Explanations & Patch Flow\n(src/ai/flows)"]
        Patch_Verifier["Pre-Flight Patch Verifier\n(src/lib/patch/patch-verifier.ts)"]
    end

    subgraph PolicyLayer["5. Policy & Gate Enforcement"]
        GateConfig["Base-Branch Gate Config\n(.secureflow.yml)"]
        TriageStore["Finding Triage Reconciliation\n(FindingTriage)"]
        IQEngine["IQEngine Policy Evaluation\n(src/lib/armor/iq.ts)"]
        Verdict["Verdict: PASS | REVIEW | BLOCK"]
    end

    subgraph PersistenceLayer["6. Persistence Layer (PostgreSQL via Prisma)"]
        PrismaClient["Prisma ORM Client\n(@/lib/prisma)"]
        DB[("PostgreSQL Database\n(ScanResult, Finding, AuditLog, Triage)")]
    end

    subgraph FeedbackLayer["7. GitHub & CI/CD Feedback"]
        GH_Checks["GitHub Check Runs\n(Pass / Neutral / Blocked)"]
        GH_Comments["Sticky PR Summary & Inline Reviews"]
        GH_SARIF["GitHub Code Scanning\n(SARIF Upload)"]
    end

    subgraph DashboardLayer["8. Mission Control Dashboard (Next.js App Router)"]
        DashNav["Dashboard Navigation & Command Palette\n(src/components/dashboard-nav.tsx)"]
        PageOverview["Mission Control\n(src/app/dashboard/page.tsx)"]
        PageFindings["Breach Attempts / Findings\n(src/app/dashboard/findings/page.tsx)"]
        PageRemediation["Patch Remediation Viewer\n(src/app/dashboard/findings/[id]/remediation)"]
        PagePolicies["Defense Strategy Policies\n(src/app/dashboard/policies/page.tsx)"]
        PageAudit["Vault Audit Logs\n(src/app/dashboard/audit/page.tsx)"]
    end

    %% Trigger Connections
    Developer --> HuskyHook
    HuskyHook --> CLI
    CLI --> Precheck
    Developer --> GH_Action
    GH_Action --> CLI
    Developer --> GH_PR
    GH_PR --> WebhookRoute
    WebhookRoute --> BullMQ

    %% Queue to Worker
    BullMQ --> FairScheduler
    FairScheduler --> Worker
    Worker <--> PRLock
    Worker --> ArmorScanner

    %% Scanner Execution
    ArmorScanner --> Precheck
    ArmorScanner --> WorkflowRules
    ArmorScanner --> DepRules
    ArmorScanner --> IaCRules
    ArmorScanner --> Masking

    %% AI Pipeline
    Masking --> AI_Breaker
    AI_Config --> AI_Breaker
    AI_Breaker <--> AI_Providers
    AI_Providers --> AI_Flows
    AI_Flows --> Patch_Verifier

    %% Policy & Decisions
    ArmorScanner --> TriageStore
    TriageStore --> IQEngine
    GateConfig --> IQEngine
    IQEngine --> Verdict

    %% Persistence
    Worker --> PrismaClient
    CLI -.->|CLI Local/Cloud API| PrismaClient
    PrismaClient --> DB

    %% External Feedback
    Verdict --> GH_Checks
    Verdict --> GH_Comments
    Verdict --> GH_SARIF

    %% Dashboard Visualization
    DB --> PageOverview
    DB --> PageFindings
    DB --> PageRemediation
    DB --> PagePolicies
    DB --> PageAudit
    DashNav --> PageOverview
```

---

## 3. Pull Request Webhook Lifecycle

1. **HTTP Ingestion**: GitHub delivers a POST request to `/api/webhooks/github`.
2. **Rate Limiting**: `withRateLimit` enforces an IP/token window of 50 requests per 60 seconds (`src/lib/middleware/rate-limit.ts`).
3. **Header & Signature Verification**: Checks `content-length` and verifies HMAC SHA-256 signatures with secret rotation (`src/lib/github/webhook-verification.ts`).
4. **Deduplication**: `isDuplicateDelivery` executes an atomic Redis `SET ... NX EX 86400` check (`src/lib/github/webhook-dedup.ts`).
5. **Queue Buffering**: Enqueues job in BullMQ `github-webhooks` with deterministic `jobId` and returns HTTP `202 Accepted`.
6. **Worker Processing**: Background worker claims the job, acquires the distributed lock (`src/lib/queue/lock.ts`), and fetches changed file diffs.
7. **Scanning**: Executes deterministic checks, secret masking, and LLM completions.
8. **Policy Evaluation**: `IQEngine` evaluates findings against base-branch gate configuration.
9. **Feedback & Storage**: Updates GitHub Check Runs, posts PR review comments, uploads SARIF reports, and persists records to PostgreSQL in a Prisma transaction.

---

## 4. Sequence Diagram: Webhook to PR Comment & Check Run

```mermaid
sequenceDiagram
    autonumber
    actor Developer
    participant GitHub as GitHub Platform
    participant WebhookRoute as api/webhooks/github (Next.js)
    participant Redis as Redis (BullMQ & Locks)
    participant Worker as Queue Worker
    participant Octokit as GitHub Octokit App
    participant Scanner as ArmorIQScanner & Precheck
    participant Groq as Groq / Local LLM API
    participant Genkit as Genkit AI Flows
    participant IQEngine as ArmorIQPolicyEngine
    participant Postgres as PostgreSQL (Prisma)

    Developer->>GitHub: Push commits / Open Pull Request
    GitHub->>WebhookRoute: POST /api/webhooks/github (X-Hub-Signature-256)

    critical Admission & Signature Verification
        WebhookRoute->>WebhookRoute: withRateLimit (50 req/60s) & IP allowlist check
        WebhookRoute->>WebhookRoute: Check Content-Length / stream max bytes & Delivery ID
        WebhookRoute->>WebhookRoute: verifyWebhookSignatureWithRotation() (constant-time HMAC)
        WebhookRoute->>Redis: claimPersistentWebhookDelivery(deliveryId)
        Redis-->>WebhookRoute: Unique delivery (not replayed)
    end

    WebhookRoute->>Postgres: enqueueWebhookScanJob() -> create ScanJob & WebhookDelivery

    alt Redis Available
        WebhookRoute->>Redis: addWebhookJob("github-webhooks", jobId)
    else Redis Unavailable / Enqueue Error
        WebhookRoute->>WebhookRoute: Optional after() inline fallback (WEBHOOK_USE_AFTER_HOOK)
    end

    WebhookRoute-->>GitHub: 202 Accepted {"status": "queued", "scanJobId": ...}

    Note over Worker,Redis: Asynchronous Queue Consumer
    Redis->>Worker: Claim Job from "github-webhooks"
    Worker->>Postgres: prisma.webhookEvent.findUnique(deliveryId)
    Postgres-->>Worker: null (unprocessed)

    Worker->>Redis: acquireLock("pr-scan:repo:pr") with 20s heartbeat
    Worker->>Octokit: fetchPullRequestFiles() via ThrottledOctokit
    Octokit-->>Worker: Changed files & unified diff patches
    Worker->>Octokit: upsertSecureFlowComment("Evaluating...")

    critical Multi-Stage Security Scanning
        Worker->>Scanner: Run deterministic rules (Secrets, Workflows, Deps, IaC)
        Worker->>Scanner: Mask secrets & chunk diff within token budget
        Scanner->>Groq: chat.completions.create (SCAN_FALLBACK_MODELS + CircuitBreaker)
        Groq-->>Scanner: Raw JSON findings
        Scanner-->>Worker: Aggregated ScanFindings
    end

    Worker->>Worker: computeFingerprint() per finding
    Worker->>Postgres: Reconcile FindingTriage dismissals & SuppressionRules
    Postgres-->>Worker: Active (unsuppressed) findings

    Worker->>Genkit: Enrich active findings (AI_EXPLANATION_CONCURRENCY = 3)
    Genkit->>Groq: Generate explanations & patch diffs (verified via patch-verifier)
    Groq-->>Genkit: Structured remediation metadata
    Genkit-->>Worker: Enriched findings

    critical Policy & Gate Evaluation
        Worker->>Octokit: Load gate config from base branch (.secureflow.json / .secureflow.yml)
        Worker->>Postgres: Merge InstallationSettings & active UserPolicyToggles
        Worker->>IQEngine: evaluateFindings(activeFindings, gateConfig)
        IQEngine-->>Worker: Decision: PASS | REVIEW REQUIRED | BLOCKED
    end

    critical GitHub PR Comments & Status Feedback
        Worker->>Octokit: postScanCheckRun(conclusion, summary)
        Worker->>Octokit: postSuggestedChangesReview(inlineComments)
        Note right of Octokit: On review API error, all findings fall back into sticky summary
        Worker->>Octokit: upsertSecureFlowComment(final security report)
        Worker->>Octokit: publishScanSarifAnalysis() (opt-in non-blocking)
    end

    critical Database Persistence
        Worker->>Postgres: prisma.pullRequest.upsert() + prisma.scanResult.create()
        Worker->>Postgres: prisma.finding.createMany() + prisma.auditLog.create()
        Worker->>Postgres: prisma.webhookEvent.create(deliveryId) + update ScanJob
    end

    Worker->>Redis: releaseLock("pr-scan:repo:pr")
    Worker-->>Redis: Job completed
```

---

## 5. Contributor Extension Guide

This section explains where and how new contributors can extend SecureFlow by adding rules, AI providers, and dashboard pages.

### 5.1 Where to Add a New Security Rule

SecureFlow separates rules into deterministic static checks and AI detection rules.

#### Step 1: Choose the Appropriate Rule Domain

- **Workflow Rules** (`src/lib/rules/workflow-rules.ts`): Inspects `.github/workflows/*.yml` for CI/CD security flaws (e.g. untrusted code checkout, unpinned actions, script injection).
- **Dependency Rules** (`src/lib/rules/dependency-rules.ts`): Scans software manifests (`package.json`, `requirements.txt`) for high-risk or malicious packages.
- **IaC Rules** (`src/lib/rules/iac-rules.ts`): Checks Dockerfiles, Terraform, Kubernetes, and Helm manifests for misconfigurations.
- **Secret Detection Rules** (`src/lib/armor/secret-detector.ts`): High-speed regex and entropy detection for hardcoded tokens and credentials.
- **CLI Secret Indicators** (`packages/cli/src/scanner.ts`): Terminal-side secret logging patterns checked during pre-commit.

#### Step 2: Implement the Rule Function

In the corresponding file in `src/lib/rules/`, write a deterministic analysis function returning `ScanFinding[]`:

```typescript
// Example rule in src/lib/rules/workflow-rules.ts
export function checkCustomWorkflowSecurity(content: string, filename: string): ScanFinding[] {
  const findings: ScanFinding[] = [];
  // Parse AST or lines
  if (content.includes("dangerous-command")) {
    findings.push({
      type: "Dangerous CI Workflow Command",
      severity: "HIGH",
      description: "Detected execution of an unvalidated external script.",
      fileLocation: filename,
      codeSnippet: "dangerous-command",
      remediation: "Pin the script SHA or validate input parameters.",
    });
  }
  return findings;
}
```

#### Step 3: Register in the Scanner Engine

Wire your new rule into `ArmorIQScanner.scanPullRequest` in `src/lib/armor/scanner.ts`:

```typescript
// Inside ArmorIQScanner.scanPullRequest in src/lib/armor/scanner.ts:
const customFindings = checkCustomWorkflowSecurity(file.patch, file.filename);
deterministicFindings.push(...customFindings);
```

#### Step 4: Write Unit Tests

Add tests matching your rule in `src/lib/rules/<rule-file>.test.ts`:

```bash
npx vitest run src/lib/rules/workflow-rules.test.ts
```

---

### 5.2 Where to Add a New AI Provider

SecureFlow supports multiple LLM providers (`groq`, `ollama`, `vllm`, `openai`, `custom`) configured via `AI_PROVIDER`, `AI_MODEL`, and `AI_BASE_URL`.

#### Step 1: Register Provider Name

Add the provider to `SUPPORTED_AI_PROVIDERS` in:

- `src/ai/model-config.ts` (`SUPPORTED_AI_PROVIDERS = ["groq", "ollama", "vllm", "openai", "custom", "my_new_provider"] as const`)
- `packages/cli/src/lib/local-mode.ts` (`SUPPORTED_AI_PROVIDERS`)

#### Step 2: Update Environment Schema

Add the provider to the Zod schema validation in `src/lib/env.ts`:

```typescript
// In src/lib/env.ts
AI_PROVIDER: z.enum(["groq", "ollama", "vllm", "openai", "custom", "my_new_provider"]).default("groq"),
```

#### Step 3: Configure Default Endpoints & Models

In `src/ai/model-config.ts`, define default model tags and endpoint fallbacks in `DEFAULT_PROVIDER_MODELS` and `DEFAULT_PROVIDER_URLS`:

```typescript
// In src/ai/model-config.ts
const DEFAULT_PROVIDER_MODELS = {
  // ...
  my_new_provider: "my-model-name",
};
```

#### Step 4: Wire Provider Adapter

In `src/ai/genkit.ts`, initialize the provider SDK instance inside `getAiInstance()` or configure the OpenAI-compatible HTTP client adapter.

#### Step 5: Configure Circuit Breaker & Fallbacks

In `src/ai/resilience.ts`, add model references to the fallback chain so outages degrade gracefully to secondary models.

#### Step 6: Verify Configuration Tests

Run the AI model configuration test suites:

```bash
npx vitest run src/ai/model-config.test.ts src/ai/genkit.test.ts packages/cli/src/lib/local-mode.test.ts
```

---

### 5.3 Where to Add a New Dashboard Page

SecureFlow's dashboard uses Next.js App Router under `src/app/dashboard/`. To see production examples of dashboard views, reference existing implementations like `src/app/dashboard/audit/page.tsx` and `src/app/dashboard/findings/page.tsx`.

#### Step 1: Create the Page Route

Create a new directory and `page.tsx` file inside `src/app/dashboard/` (e.g. creating `src/app/dashboard/<your-view>/page.tsx` following the structure of `src/app/dashboard/audit/page.tsx`):

```tsx
import { Metadata } from "next";

export const metadata: Metadata = {
  title: "New Feature | SecureFlow",
};

export default async function NewFeaturePage() {
  return (
    <div className="space-y-6 p-6">
      <h1 className="text-2xl font-bold tracking-tight">New Security Feature</h1>
      <p className="text-muted-foreground">Manage and monitor feature metrics.</p>
    </div>
  );
}
```

#### Step 2: Register in Navigation Menu

Add the item to `NAV_ITEMS` in `src/components/dashboard-nav.tsx`:

```typescript
// In src/components/dashboard-nav.tsx
import { Sparkles } from "lucide-react";

const NAV_ITEMS = [
  // ...
  { name: "New Feature", href: "/dashboard/new-feature", icon: Sparkles },
];
```

#### Step 3: Register in Command Palette

Add the route to the searchable quick actions in `src/components/command-palette.tsx`:

```typescript
// In src/components/command-palette.tsx
const PAGES = [
  // ...
  { name: "New Feature", href: "/dashboard/new-feature", category: "Navigation" },
];
```

#### Step 4: Add Backend Route (If Needed)

If your page requires custom API data, create a route handler under `src/app/api/` (refer to existing handlers such as `src/app/api/findings/route.ts`):

```typescript
// In src/app/api/<your-view>/route.ts (modeled on src/app/api/findings/route.ts)
import { NextResponse } from "next/server";

export async function GET() {
  return NextResponse.json({ ok: true });
}
```

#### Step 5: Test the Page

Add a component test modeled after existing dashboard test suites (e.g., `src/app/dashboard/findings/page.test.tsx` or `src/app/dashboard/audit/page.test.tsx`) and verify with Vitest:

```bash
npx vitest run src/app/dashboard/findings/page.test.tsx
```

---

## 6. Failure Paths, Dead-Letter Queues (DLQ) & Circuit Breakers

SecureFlow includes explicit failure-handling paths so invalid deliveries, transient LLM outages, and GitHub API rate limits degrade safely without leaving pull requests silently unverified.

### 6.1 Failure Path Matrix

| Failure Category                                                               | Where Detected & Handled                                                                                                                                                                                                                                        | Response / Recovery Behavior                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| :----------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Invalid Webhook Signature & Admission Failures**                             | [`src/app/api/webhooks/github/route.ts`](../src/app/api/webhooks/github/route.ts), [`src/lib/github/webhook-verification.ts`](../src/lib/github/webhook-verification.ts), [`src/lib/github/webhook-ip-allowlist.ts`](../src/lib/github/webhook-ip-allowlist.ts) | Admission runs strictly in order (`IP allowlist` -> `maxBytes` -> `deliveryId` -> `HMAC signature` -> `dedup` -> `JSON parse`). Disallowed IPs return `403`, oversized payloads return `413`, missing delivery IDs return `400`, and missing/mismatched `x-hub-signature-256` headers (checked against active and grace-period rotated secrets via `verifyWebhookSignatureWithRotation`) record a sanitized `WebhookDelivery` row (`outcome: "rejected"`, `reasonCode: "BAD_SIGNATURE"`) and immediately return HTTP `401` before JSON parsing or Redis key writes.                                                                                                                                                         |
| **LLM Errors (429 Rate Limits, Timeouts, Outages, Malformed Output)**          | [`src/ai/resilience.ts`](../src/ai/resilience.ts), [`src/lib/armor/scanner.ts`](../src/lib/armor/scanner.ts), [`src/ai/genkit.ts`](../src/ai/genkit.ts), [`src/lib/queue/worker.ts`](../src/lib/queue/worker.ts)                                                | `CircuitBreaker` (`RedisCircuitBreakerStateStore`) and `executeWithFallbackAndRetry` route requests across `SCAN_FALLBACK_MODELS` when a model hits consecutive failures or timeouts (`ScannerTimeoutError`). `ArmorIQScanner` retries transient failures with backoff capped at `MAX_RETRY_WAIT_MS` (`15_000 ms`) and degrades cleanly by preserving deterministic `precheck` and rule-engine findings instead of failing open. Enrichment explanations run under `AI_EXPLANATION_CONCURRENCY = 3`; exhausted retries keep fallback explanations without blocking report publication. If `ARMORIQ_API_KEY` is unset or ArmorIQ Cloud errors, `ArmorIQService` degrades while local `ArmorIQPolicyEngine` gating continues. |
| **GitHub API Errors (Primary/Secondary Rate Limits, 403/404, 422 Diff Lines)** | [`src/lib/github/throttling.ts`](../src/lib/github/throttling.ts), [`src/lib/queue/worker.ts`](../src/lib/queue/worker.ts), [`src/lib/scanner/check-run.ts`](../src/lib/scanner/check-run.ts)                                                                   | `ThrottledOctokit` (`@octokit/plugin-throttling`) automatically retries primary/secondary rate limits up to `MAX_OCTOKIT_RETRIES = 3` (capped at `MAX_RETRY_AFTER_SECONDS = 60`), delaying BullMQ retries when longer windows apply. If `postSuggestedChangesReview` rejects an inline line (`422` / diff drift), `runPullRequestScan` catches the error and falls back to embedding all findings in `upsertSecureFlowComment`. Optional SARIF uploads (`publishScanSarifAnalysis`) catch `403`/`404` and store `Repository.codeScanningWarning`. On permanent worker failure (`attempts >= 3`), `postScanFailureCheck` posts a fail-closed check run (`conclusion: "failure"`).                                            |

### 6.2 Failure Routing Topology

```mermaid
flowchart TD
    WebhookReq["Incoming GitHub Webhook"] --> AdmissionCheck{"Admission & HMAC\nSignature Valid?"}
    AdmissionCheck -->|Invalid IP / Size / Sig| RejectDelivery["Record WebhookDelivery (rejected)\nReturn 400 / 401 / 403 / 413"]
    AdmissionCheck -->|Verified| EnqueueJob["Enqueue ScanJob + BullMQ"]

    EnqueueJob --> WorkerRun["Worker Execution Attempt"]
    WorkerRun -->|Success| CompleteSuccess["Post Check + Sticky Comment\nMark WebhookEvent Done"]

    WorkerRun -->|GitHub / Transient Error\nAttempt < 3| ExponentialRetry["BullMQ Exponential Retry\n(ThrottledOctokit + backoff)"]
    ExponentialRetry --> WorkerRun

    WorkerRun -->|Inline Review 422 / API Error| SummaryFallback["Fallback: Include All Findings\nin upsertSecureFlowComment"]
    SummaryFallback --> CompleteSuccess

    WorkerRun -->|Permanent Failure\nAttempt >= 3| DLQ_Route["BullMQ Dead Letter Queue\n(github-webhooks-dlq)"]
    DLQ_Route --> FailClosedCheck["Post Fail-Closed Check Run\n(postScanFailureCheck: failure)"]
    DLQ_Route --> AutoRetryWorker["DLQ Auto-Retry Worker\n(src/lib/queue/dlq-auto-retry.ts)"]

    subgraph CircuitBreakerSubsystem["AI Provider Circuit Breaker (src/ai/resilience.ts)"]
        LLM_Call["Groq / Genkit Call"] --> BreakerCheck{"Circuit State?"}
        BreakerCheck -->|CLOSED| LLM_Execute["Execute Model Call"]
        BreakerCheck -->|OPEN| FallbackModelChain["Switch to Next Model in\nSCAN_FALLBACK_MODELS"]
        LLM_Execute -->|429 / Timeout / 5xx| TripOpen["Increment Failures -> OPEN\n(RedisCircuitBreakerStateStore)"]
        TripOpen --> FallbackModelChain
        FallbackModelChain -->|All Models Exhausted| DeterministicDegrade["Keep Deterministic Precheck\n& Fallback Explanations"]
    end
```

### 6.3 Key Failure Controls

1. **Early Rejection Without Oracle Leaks**: Invalid or missing signatures fail with `401` before JSON parsing or deduplication in `src/app/api/webhooks/github/route.ts`.
2. **Fail-Closed Security Guarantee**: Permanent worker failures invoke `postScanFailureCheck` (`src/lib/queue/worker.ts` / `src/lib/scanner/check-run.ts`) to mark the commit check run `failure`.
3. **Graceful GitHub Comment & SARIF Degradation**: Inline review failures fall back to sticky summary comments (`upsertSecureFlowComment`), and missing Security/SARIF permissions record a dashboard warning without aborting the PR scan.
4. **Queue DLQ & Auto-Retry Worker**: Jobs failing all 3 attempts move to BullMQ `github-webhooks-dlq` (`src/lib/queue/webhookQueue.ts`) and are inspected/replayed by `dlqAutoRetryWorker` (`src/lib/queue/dlq-auto-retry.ts`).
5. **AI Circuit Breaker**: `CircuitBreaker` (`src/ai/resilience.ts`) tracks failures per model across worker replicas via `RedisCircuitBreakerStateStore` and falls back through `SCAN_FALLBACK_MODELS`.
6. **Distributed Lock Lease**: PR scan locks (`src/lib/queue/lock.ts`) use a 60s TTL renewed every 20s so crashed workers cannot wedge future commits.

---

## 7. PostgreSQL Data Model (Prisma Schema)

All 40 models in [`prisma/schema.prisma`](../prisma/schema.prisma) and their foreign-key relations are represented below:

```mermaid
erDiagram
    User ||--o{ Account : "has"
    User ||--o{ Session : "has"
    User ||--o{ Repository : "owns"
    User ||--o{ UserPolicyToggle : "configures"
    User ||--o{ PolicyVersion : "authors"
    User ||--o{ UserRole : "assigned"
    User ||--o{ AuditLog : "generates"
    User ||--o{ SavedView : "saves"
    User ||--o{ ApiToken : "issues"
    User ||--o{ OutboundWebhook : "registers"
    User ||--o{ ChatAlertChannel : "configures"
    User ||--o{ SuppressionRule : "creates"
    User ||--o{ FindingTriage : "assigned_to"
    User ||--o| OrganizationMember : "belongs_to"
    User ||--o{ SecurityDigest : "receives"
    User ||--o{ FindingNote : "writes"
    User ||--o{ Notification : "receives"

    Role ||--o{ UserRole : "grants"
    Role ||--o{ RolePermission : "includes"
    Permission ||--o{ RolePermission : "mapped_to"

    PolicyTemplate ||--o{ UserPolicyToggle : "toggled_by"
    PolicyTemplate ||--o{ PolicyVersion : "versions"

    Repository ||--o{ PullRequest : "tracks"
    Repository ||--o{ WebhookEvent : "logs"
    Repository ||--o{ FindingTriage : "suppresses"
    Repository ||--o{ ScanJob : "queues"
    Repository ||--o{ StoredScanInput : "snapshots"

    PullRequest ||--o{ ScanResult : "evaluated_by"
    PullRequest ||--o{ WebhookEvent : "receives"
    PullRequest ||--o{ ScanJob : "runs"
    PullRequest ||--o{ StoredScanInput : "snapshots"

    ScanResult ||--o{ Finding : "contains"
    Finding ||--o| RemediationPatch : "generates"
    Finding ||--o{ ArmorIQEnforcementLog : "audits"
    Finding ||--o{ FindingNote : "annotated_by"

    ScanJob ||--o{ ArmorIQEnforcementLog : "records"
    SuppressionRule ||--o{ SuppressionRuleEvent : "emits"
    OutboundWebhook ||--o{ OutboundWebhookDelivery : "delivers"

    User {
        string id PK
        string githubLogin UK
        string codename UK
        string email UK
        boolean voiceAlertsEnabled
        boolean weeklyDigestEnabled
        string preferredLocale
        datetime createdAt
    }

    Account {
        string userId FK
        string type
        string provider PK
        string providerAccountId PK
        int expires_at
    }

    Session {
        string sessionToken PK
        string userId FK
        datetime expires
    }

    VerificationToken {
        string identifier PK
        string token PK
        datetime expires
    }

    OrganizationMember {
        string id PK
        string organizationSlug
        string userId FK
        OrganizationMemberRole role
    }

    Role {
        string id PK
        string name UK
        string description
    }

    Permission {
        string id PK
        string action UK
        string description
    }

    UserRole {
        string id PK
        string userId FK
        string roleId FK
    }

    RolePermission {
        string id PK
        string roleId FK
        string permissionId FK
    }

    ApiToken {
        string id PK
        string userId FK
        string name
        string tokenHash UK
        string tokenPrefix
        datetime expiresAt
        datetime revokedAt
        datetime lastUsedAt
    }

    Repository {
        string id PK
        bigint githubId UK
        string fullName
        string owner
        boolean isActive
        boolean codeScanningEnabled
        boolean baselineScanEnabled
        string userId FK
    }

    PolicyTemplate {
        string id PK
        string name
        FindingSeverity severity
        string action
        json rules
        boolean isDefault
    }

    UserPolicyToggle {
        string id PK
        string userId FK
        string policyTemplateId FK
        boolean isActive
    }

    PolicyVersion {
        string id PK
        string policyTemplateId FK
        string userId FK
        int versionNumber
        string name
        FindingSeverity severity
        string action
        json rules
        string changeType
    }

    PullRequest {
        string id PK
        bigint githubId UK
        int prNumber
        string title
        PRState state
        PRStatus status
        string authorLogin
        string repositoryId FK
    }

    ScanResult {
        string id PK
        string pullRequestId FK
        string headSha
        json gateConfig
        json hunkHashes
        int riskScore
        PolicyDecision policyDecision
        string scanType
        datetime createdAt
    }

    Finding {
        string id PK
        string scanResultId FK
        FindingType type
        FindingSeverity severity
        FindingSource source
        string fileLocation
        int lineStart
        int lineEnd
        string fingerprint
        boolean promptInjectionSuspected
        string suppressionStatus
        boolean isBaseline
    }

    FindingNote {
        string id PK
        string findingId FK
        string authorId FK
        string text
        datetime createdAt
    }

    FindingTriage {
        string id PK
        string repositoryId FK
        string fingerprint
        FindingTriageStatus status
        DismissalReason dismissalReason
        string assigneeId FK
        datetime expiresAt
    }

    RemediationPatch {
        string id PK
        string findingId FK
        string patchDiff
        string status
    }

    StoredScanInput {
        string id PK
        string repositoryId FK
        string pullRequestId FK
        string headSha
        string filesJson
        int tokenEstimate
    }

    SuppressionRule {
        string id PK
        string name
        string scope
        string reason
        string createdById FK
        datetime expiresAt
    }

    SuppressionRuleEvent {
        string id PK
        string ruleId FK
        string repositoryId
        string findingFingerprint
        datetime createdAt
    }

    WebhookEvent {
        string id PK
        string deliveryId UK
        string repositoryId FK
        string pullRequestId FK
        datetime processedAt
    }

    WebhookDelivery {
        string id PK
        string deliveryId
        string eventType
        string outcome
        string reasonCode
        string installationId
        datetime createdAt
    }

    ScanJob {
        string id PK
        string repositoryId FK
        string pullRequestId FK
        string deliveryId
        string commitKey
        ScanJobStatus status
        int attempts
        PolicyDecision policyDecision
        datetime queuedAt
        datetime completedAt
    }

    ArmorIQEnforcementLog {
        string id PK
        string scanJobId FK
        string findingId FK
        string agentId
        string toolName
        string decision
        string proofHash
    }

    AuditLog {
        string id PK
        string userId FK
        string action
        string resource
        string decision
        string previousHash
        string entryHash
        datetime timestamp
    }

    AuditEventLedger {
        string id PK
        int sequenceNum UK
        string action
        json payload
        string previousHash
        string currentHash UK
    }

    SavedView {
        string id PK
        string userId FK
        string name
        json filters
    }

    Notification {
        string id PK
        string userId FK
        NotificationType type
        string title
        datetime readAt
        datetime createdAt
    }

    OutboundWebhook {
        string id PK
        string userId FK
        string url
        boolean enabled
    }

    OutboundWebhookDelivery {
        string id PK
        string webhookId FK
        string eventId
        string event
        int statusCode
        int attempts
    }

    ChatAlertChannel {
        string id PK
        string userId FK
        string provider
        string minSeverity
        boolean enabled
    }

    SecurityDigest {
        string id PK
        string userId FK
        datetime startDate
        datetime endDate
        int blockedPrsCount
        datetime sentAt
    }

    AudioDebriefCache {
        string id PK
        string findingId
        string contentHash UK
        string format
        int hitCount
    }

    ScanCache {
        string id PK
        string cacheKey UK
        string findingsJson
        int hitCount
        datetime expiresAt
    }

    InstallationSettings {
        string id PK
        string installationId UK
        string gateBlockOn
        string gateReviewOn
        int monthlyTokenBudget
        string budgetExhaustedAction
    }

    InstallationTokenUsage {
        string id PK
        string installationId
        string repositoryId
        string scanResultId
        int totalTokens
        string source
    }

    IdempotencyKey {
        string id PK
        string userId
        string scope
        string key
        int statusCode
        datetime expiresAt
    }
```

---

## 8. Key Source File Directory

| Functional Area            | Source File Path                                              | Description                                                       |
| :------------------------- | :------------------------------------------------------------ | :---------------------------------------------------------------- |
| **CLI Entry Point**        | `packages/cli/src/index.ts`                                   | CLI option parsing, scan orchestrator, output format router       |
| **CLI Pattern Scanner**    | `packages/cli/src/scanner.ts`                                 | Secret detector, entropy calculator, and formatting engine        |
| **CLI Ignore Rules**       | `packages/cli/src/ignore.ts`                                  | `.secureflowignore` parser and path glob matcher                  |
| **CLI Local Cache**        | `packages/cli/src/cache.ts`                                   | Local hash cache and ruleset version invalidator                  |
| **CLI API Client**         | `packages/cli/src/lib/api-client.ts`                          | Remote scan and SBOM API client                                   |
| **CLI Terminal UI**        | `packages/cli/src/lib/tui.ts`                                 | ANSI styling, progress indicator, and spinner                     |
| **Webhook Ingestion**      | `src/app/api/webhooks/github/route.ts`                        | Ingestion route handler, rate limit, verification, and enqueueing |
| **Webhook Security**       | `src/lib/github/webhook-verification.ts`                      | HMAC SHA-256 validation with zero-downtime secret rotation        |
| **Deduplication**          | `src/lib/github/webhook-dedup.ts`                             | Atomic Redis delivery ID deduplication with 24h TTL               |
| **Queue Definitions**      | `src/lib/queue/webhookQueue.ts`                               | BullMQ `github-webhooks` and `github-webhooks-dlq` setup          |
| **Fair Queue Scheduler**   | `src/lib/queue/fair-scheduler.ts`                             | Round-robin scheduler & per-installation concurrency limits       |
| **Queue Worker**           | `src/lib/queue/worker.ts`                                     | Core background job consumer, distributed lock, scan dispatcher   |
| **Distributed Locks**      | `src/lib/queue/lock.ts`                                       | Redis distributed lock primitives and heartbeat renewal           |
| **Deterministic Precheck** | `src/lib/armor/precheck.ts`                                   | High-speed regex and entropy secret scanner                       |
| **Secret Detection**       | `src/lib/armor/secret-detector.ts`                            | Regex and entropy-based credential detector                       |
| **Secret Redaction**       | `src/lib/armor/secret-masking.ts`                             | Ingress and egress secret masking and redaction                   |
| **Workflow Rules**         | `src/lib/rules/workflow-rules.ts`                             | GitHub Actions workflow security checks                           |
| **Dependency Rules**       | `src/lib/rules/dependency-rules.ts`                           | Package manifest vulnerability rules                              |
| **IaC Rules**              | `src/lib/rules/iac-rules.ts`                                  | Infrastructure as Code configuration checks                       |
| **Scanner Engine**         | `src/lib/armor/scanner.ts`                                    | `ArmorIQScanner` diff parser, Groq client, and model failover     |
| **Policy Engine**          | `src/lib/armor/iq.ts`                                         | `IQEngine` finding evaluation against gate rules                  |
| **Gate Configuration**     | `src/lib/scanner/gate-config.ts`                              | Base-branch `.secureflow.yml` / `gate.yaml` loader                |
| **AI Model Configuration** | `src/ai/model-config.ts`                                      | AI provider definitions and model resolution                      |
| **AI Genkit Adapter**      | `src/ai/genkit.ts`                                            | Provider SDK initialization and instance management               |
| **AI Explanations**        | `src/ai/flows/developer-receives-ai-security-explanations.ts` | Genkit explanation flow                                           |
| **AI Remediation Patches** | `src/ai/flows/generate-remediation-patch.ts`                  | Automated patch generation flow                                   |
| **AI Resilience**          | `src/ai/resilience.ts`                                        | Multi-replica Redis circuit breaker and model failover router     |
| **Patch Verification**     | `src/lib/patch/patch-verifier.ts`                             | Isolated temporary workspace patch apply & syntax validation      |
| **Check Runs**             | `src/lib/scanner/check-run.ts`                                | GitHub Check Run creator and fail-closed error poster             |
| **PR Comments**            | `src/lib/github/sticky-comment.ts`                            | Sticky PR comment updater maintaining scan report                 |
| **Code Scanning**          | `src/lib/github/code-scanning.ts`                             | SARIF format generator and GitHub Code Scanning uploader          |
| **Mission Control Page**   | `src/app/dashboard/page.tsx`                                  | Next.js dashboard overview page                                   |
| **Findings Page**          | `src/app/dashboard/findings/page.tsx`                         | Findings list and triage UI                                       |
| **Dashboard Navigation**   | `src/components/dashboard-nav.tsx`                            | Main sidebar navigation items                                     |
| **Command Palette**        | `src/components/command-palette.tsx`                          | Quick navigation keyboard switcher (`Cmd+K`)                      |
| **Database Schema**        | `prisma/schema.prisma`                                        | PostgreSQL relational schema and Prisma models                    |
