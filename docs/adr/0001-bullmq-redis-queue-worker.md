# ADR-0001: Asynchronous PR Scanning with BullMQ & Redis Workers

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decision Owners:** SecureFlow Architecture & Queue Maintainers

## Context

GitHub expects webhook HTTP deliveries (`POST /api/webhooks/github`) to return quickly (well within GitHub's 10-second delivery timeout). A single pull request scan, however, can fetch hundreds or thousands of PR files, run AST/regex secret detection, redact findings, call LLM endpoints with rate-limit retries, generate Check Run annotations, and update sticky PR comments. Running all of that work synchronously inside the HTTP handler risks timeouts, duplicate concurrent runs on rapid commits, and dropped scans during traffic bursts.

## Decision

Decouple webhook ingestion from scan execution using **BullMQ** queues backed by **Redis**:

- **Fast Webhook Ingestion (`src/app/api/webhooks/github/route.ts`)**: Verify webhook signatures, deduplicate deliveries, enqueue jobs into Redis (`src/lib/queue/webhookQueue.ts`, `src/lib/queue/scanQueue.ts`), and respond promptly.
- **Dedicated Background Workers (`src/lib/queue/worker.ts`, `scripts/start-worker.ts`)**: Execute PR scans, SBOM analysis (`sbomQueue.ts` / `sbomWorker.ts`), and outbound alert delivery (`outboundWebhookQueue.ts` / `outboundWorker.ts`) asynchronously.
- **Concurrency & Reliability Controls**:
  - Per-PR distributed locks (`src/lib/queue/lock.ts`) and job coalescing (`job-coalescer.ts`) avoid overlapping scans on rapid pushes.
  - Fair multi-tenant scheduling (`fair-scheduler.ts`) and installation capacity controls (`installation-scan-capacity.ts`) prevent one noisy repository from starving others.
  - Backpressure handling and Dead-Letter Queues (`dlq.ts`, `dlq-auto-retry.ts`, `remediationDlq.ts`) capture permanent failures without losing auditability.
- **Inline Worker Fallback (`src/lib/queue/inline-worker-flag.ts`)**: Allows smoke tests and minimal local deployments without a separate worker daemon to run scans directly when opted in.

## Alternatives Considered

- **Synchronous In-Request Scanning:** Rejected because multi-file diffs and LLM calls exceed GitHub webhook timeouts and leave no retry or queue visibility.
- **Postgres-Polled Job Table Only:** Rejected because high-frequency rate limiting, distributed PR locks, delayed retries, and cancellation/coalescing fit Redis + BullMQ natively without putting polling load on PostgreSQL.

## Consequences

### Positive

- Webhook handlers stay fast and responsive under webhook bursts.
- Automatic retries, exponential backoff, fair scheduling, and DLQ inspection improve scan reliability.
- Independent scaling of web pods and worker pods (including Kubernetes HPA in Helm charts).

### Trade-offs & Mitigations

- Self-hosted deployments must run Redis alongside PostgreSQL; Docker Compose configures Redis with AOF persistence (`--appendonly yes --appendfsync everysec`) and `noeviction` (`docker-compose.yml`) so queued jobs survive container restarts.
- Requires graceful shutdown handling (`src/lib/queue/shutdown.ts`) so in-flight Check Runs are not left hanging during deploys.

## Related Files & References

- `src/lib/queue/redis.ts`, `src/lib/queue/webhookQueue.ts`, `src/lib/queue/worker.ts`
- `src/lib/queue/fair-scheduler.ts`, `src/lib/queue/dlq.ts`, `src/lib/queue/lock.ts`
- [Architecture & Contributor Guide](../ARCHITECTURE.md)
- [Operator Runbook](../runbook.md)
