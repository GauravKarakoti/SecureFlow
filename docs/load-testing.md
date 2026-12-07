# Webhook Load Testing & Performance Benchmarks

This guide explains how to run the automated k6 load testing suite for SecureFlow's GitHub webhook ingestion pipeline (`/api/webhooks/github`), configure repeatable `pull_request` arrival rates with the LLM mocked, verify latency and error rate thresholds, and interpret baseline results.

---

## 1. Overview & Performance Goals

Inbound GitHub webhooks must ingest bursts of pull request events (e.g., bulk merges, monorepo pushes, CI re-runs) and respond promptly with `202 Accepted` (`{"status":"queued"}`). GitHub enforces a strict 10-second delivery timeout; if the endpoint responds slowly or drops requests under load, GitHub marks deliveries as failed and disables webhook delivery.

The load test suite (`load-tests/webhook.k6.js`) measures performance across critical ingress stages:

- **HMAC-SHA256 Signature Verification**: Constant-time crypto validation (`X-Hub-Signature-256`) using the configured webhook secret.
- **Request Size & Header Normalization**: Enforcing byte caps and `X-GitHub-Delivery` UUID constraints before body parsing.
- **Deduplication Check**: Atomic Redis + PostgreSQL `claimPersistentWebhookDelivery` verification.
- **Payload Parsing**: JSON parsing into typed structures.
- **Durable Job Persistence & BullMQ Delegation**: Creating `ScanJob` / `WebhookDelivery` records and enqueuing onto `webhookQueue`.
- **LLM Mocking (`MOCK_LLM=true`)**: Any downstream scanner/verification work bypasses external Groq calls via `src/lib/scanner/mock-llm.ts`, preventing real API usage or external network latency.

---

## 2. Configurable Rate & Script Parameters

`load-tests/webhook.k6.js` uses `load-tests/helpers/config.js`, `load-tests/helpers/payload.js`, and `load-tests/helpers/signature.js` to drive configurable load profiles via environment variables:

| Environment Variable       | Default                                      | Description                                                                                                                                           |
| :------------------------- | :------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `TARGET_URL`               | `http://localhost:9002`                      | Base URL or full webhook URL of the running SecureFlow instance                                                                                       |
| `GITHUB_WEBHOOK_SECRET`    | `test-webhook-secret-load-testing-only`      | Dedicated non-production HMAC signing secret matching the server                                                                                      |
| `LOAD_MODE`                | `rate`                                       | Execution profile: `rate` (`constant-arrival-rate`), `ramping` (4-stage VU burst), or `smoke` (2 VUs)                                                 |
| `RATE` (or `WEBHOOK_RATE`) | `20`                                         | Target `pull_request` requests per `TIME_UNIT` when `LOAD_MODE=rate`                                                                                  |
| `TIME_UNIT`                | `1s`                                         | Arrival-rate interval for `constant-arrival-rate`                                                                                                     |
| `DURATION`                 | `30s`                                        | Test duration in `rate` or `smoke` mode                                                                                                               |
| `PRE_ALLOCATED_VUS`        | `max(10, min(200, RATE))`                    | Initial virtual user pool allocated for `rate` mode                                                                                                   |
| `MAX_VUS`                  | `max(PRE_ALLOCATED_VUS, max(100, RATE * 4))` | Upper VU ceiling to sustain target arrival rate                                                                                                       |
| `PR_ACTION`                | `opened`                                     | Pull request event action (`opened`, `synchronize`, or `reopened`)                                                                                    |
| `ROTATE_CLIENT_IP`         | `true`                                       | Rotates `X-Forwarded-For` across 750 synthetic IPs in `192.30.252.0/22` to avoid single-IP rate limits (`50 req/60s`); set `false` to test throttling |
| `P95_THRESHOLD_MS`         | `500`                                        | Automated pass/fail threshold for `http_req_duration` p95 latency (ms)                                                                                |
| `ERROR_RATE_THRESHOLD`     | `0.01`                                       | Automated pass/fail threshold for `http_req_failed` ratio (`< 1%`)                                                                                    |

---

## 3. Defined Thresholds

The k6 suite enforces automated pass/fail thresholds:

| Metric                        | Target / SLA           | Rationale                                                                                                                    |
| :---------------------------- | :--------------------- | :--------------------------------------------------------------------------------------------------------------------------- |
| **`http_req_duration` (p95)** | **`< 500 ms`**         | 95% of incoming webhook requests must be verified and enqueued in under 500 ms, well clear of GitHub's 10s delivery timeout. |
| **`http_req_failed`**         | **`< 1%` (`< 0.01`)**  | Overall HTTP failure rate (status codes outside 2xx/3xx) must stay below 1%.                                                 |
| **`checks`**                  | **`> 99%` (`> 0.99`)** | Status is `202`/`200`, signatures accepted (`!= 401`), not throttled (`!= 429`), and server errors avoided (`< 500`).        |

---

## 4. Security & Synthetic Data Isolation

- **Dedicated Test Secret**: Uses a synthetic default secret (`test-webhook-secret-load-testing-only`). **Never run load tests using production secrets.**
- **Mocked LLM Fail-Safe**: Setting `MOCK_LLM=true` skips external Groq calls (`src/lib/scanner/mock-llm.ts`) and explicitly refuses to start if `GROQ_API_KEY` matches a live `gsk_*` key format.
- **Signed Synthetic Payloads**: Every request signs a fresh `pull_request` JSON payload (`loadtest-org/sample-repo`, synthetic PR number & branch, zero tokens/PII) with `X-Hub-Signature-256: sha256=<hex>` computed by `load-tests/helpers/signature.js`.
- **Unique Delivery IDs**: Each iteration generates a distinct RFC4122 v4 UUID for `X-GitHub-Delivery` so Redis deduplication does not short-circuit repeated requests.

---

## 5. Running Locally Against Docker Compose

### Step 1: Start the Local Stack with LLM Mocked

Use the included override [`docker-compose.loadtest.yml`](../docker-compose.loadtest.yml), which boots PostgreSQL 16, Redis 7, migrations, and the SecureFlow standalone server with `MOCK_LLM=true` and synthetic non-production credentials:

```bash
docker compose -f docker-compose.yml -f docker-compose.loadtest.yml up -d --build
```

Verify all containers are healthy:

```bash
docker compose -f docker-compose.yml -f docker-compose.loadtest.yml ps
# Ensure 'app', 'db', and 'redis' report healthy status
```

_(Alternatively, if using `.env` with `docker compose up -d`, ensure `MOCK_LLM=true`, `GROQ_API_KEY=mock-llm-key-load-testing-only`, `GITHUB_WEBHOOK_SECRET=test-webhook-secret-load-testing-only`, and `TRUSTED_PROXY_HOP_COUNT=1` are set.)_

### Step 2: Run k6 at a Configurable Rate

#### Option A: Using Local `k6` Binary

```bash
# Default constant rate: 20 req/s for 30s
npm run test:load

# Custom target arrival rate (e.g. 50 PR events/sec for 60s)
k6 run -e RATE=50 -e DURATION=60s load-tests/webhook.k6.js

# Ramping VU burst profile (5 -> 15 -> 25 VUs)
k6 run -e LOAD_MODE=ramping load-tests/webhook.k6.js

# Fast 2-VU smoke test
k6 run -e LOAD_MODE=smoke -e DURATION=10s load-tests/webhook.k6.js
```

#### Option B: Using Docker (No Local `k6` Installation Required)

```bash
# Default profile via npm shortcut
npm run test:load:docker

# Custom rate (e.g. 40 req/s for 30s) via Docker
docker run --rm -i \
  -v "${PWD}/load-tests:/load-tests" \
  --network=host \
  -e TARGET_URL=http://localhost:9002 \
  -e GITHUB_WEBHOOK_SECRET=test-webhook-secret-load-testing-only \
  -e RATE=40 \
  -e DURATION=30s \
  grafana/k6 run /load-tests/webhook.k6.js
```

> **Note for macOS/Windows Docker Desktop**: Omit `--network=host` and set `-e TARGET_URL=http://host.docker.internal:9002`.

### Step 3: Teardown

```bash
docker compose -f docker-compose.yml -f docker-compose.loadtest.yml down -v
```

---

## 6. Reference Test Setup & Baseline Results

### Test Environment Setup

| Parameter                | Configuration                                                                                                                |
| :----------------------- | :--------------------------------------------------------------------------------------------------------------------------- |
| **Stack Topology**       | Single-node Docker Compose (`postgres:16-alpine`, `redis:7-alpine`, Next.js standalone `runner`)                             |
| **LLM Configuration**    | `MOCK_LLM=true`, `MOCK_LLM_LATENCY_MS=0`, `GROQ_API_KEY=mock-llm-key-load-testing-only`                                      |
| **Ingress Rate Limiter** | 50 requests / 60s per client IP (`TRUSTED_PROXY_HOP_COUNT=1`, rotated across 750 simulated GitHub webhook IPs)               |
| **Payload Profile**      | `X-GitHub-Event: pull_request`, `action: opened`, unique RFC4122 `X-GitHub-Delivery` UUID, HMAC-SHA256 signed (~1.3 KB JSON) |

### Reference Baseline Matrix & Sample k6 Output

> **Note**: Exact latency and saturation limits depend on host CPU cores, Docker resource limits, and PostgreSQL/Redis disk I/O. Record your local `--summary-export` numbers alongside hardware specs when updating capacity baselines.

| Profile                | Arrival Rate (`RATE`)      | Duration              | Target SLA (`p95`) | Target Error Rate      | Expected Ingress Behavior                                            |
| :--------------------- | :------------------------- | :-------------------- | :----------------- | :--------------------- | :------------------------------------------------------------------- |
| **Smoke**              | 2 VUs (`LOAD_MODE=smoke`)  | 10s                   | `< 500 ms`         | `< 1%` (`0%` expected) | Validates signature verification, Redis dedup, and BullMQ enqueueing |
| **Baseline Sustained** | `20 req/s` (default)       | 30s (600 PR events)   | `< 500 ms`         | `< 1%`                 | Steady queue ingestion within single-instance Node + Postgres pool   |
| **Burst Capacity**     | `50 req/s` (`MAX_VUS=200`) | 60s (3,000 PR events) | `< 500 ms`         | `< 1%`                 | Exercises Redis + Postgres connection pool saturation boundaries     |

Illustrative `k6` terminal summary output for a passing baseline run:

```text
          /\      |‾‾| /‾‾/   /‾‾/
     /\  /  \     |  |/  /   /  /
    /  \/    \    |     (   /   ‾‾\
   /          \   |  |\  \ |  (‾)  |
  / __________ \  |__| \__\ \_____/ .io

  execution: local
     script: load-tests/webhook.k6.js
     output: -

  scenarios: (100.00%) 1 scenario, 100 max VUs, 1m0s max duration (incl. graceful stop):
           * pull_request_webhooks: 20.00 iterations/s for 30s (maxVUs: 100, gracefulStop: 30s)

     ✓ status is 202 (queued) or 200
     ✓ signature accepted (not 401)
     ✓ not rate limited (not 429)
     ✓ server error avoided (not 5xx)

     checks.........................: 100.00% ✓ 2400      ✗ 0
   ✓ http_req_duration..............: avg=38.40ms min=10.20ms med=34.10ms max=164.80ms p(90)=61.50ms p(95)=84.20ms
   ✓ http_req_failed................: 0.00%   ✓ 0         ✗ 600
     http_reqs......................: 600     20.00/s
     webhook_delivery_duration......: avg=38.40ms min=10.20ms med=34.10ms max=164.80ms p(90)=61.50ms p(95)=84.20ms
     webhook_failed_deliveries......: 0       0.00/s
     webhook_rate_limited...........: 0       0.00/s
     webhook_successful_deliveries..: 600     20.00/s
```

### Key Metrics & Troubleshooting

- **`http_req_duration` p95 > 500ms**: Check Redis connection pool latency, `DB_POOL_MAX` saturation in PostgreSQL, or CPU throttling in Docker.
- **`http_req_failed` > 1% (`401`)**: Ensure `GITHUB_WEBHOOK_SECRET` passed to `k6` matches the `app` container environment.
- **`http_req_failed` > 1% (`429`)**: Ensure `TRUSTED_PROXY_HOP_COUNT=1` is active on `app` and `ROTATE_CLIENT_IP=true` (otherwise 50 req/60s per-IP throttling engages).
- **`http_req_failed` > 1% (`500`)**: Inspect `docker compose logs app` for Postgres or Redis errors.

---

## 7. CI Exclusion & Manual GitHub Actions Workflow

Load tests are **excluded from default CI** (`.github/workflows/ci.yml`) so PR and push checks remain fast and deterministic without shared-runner latency noise.

An opt-in manual workflow is available at **`.github/workflows/webhook-load-test.yml`**:

- Trigger manually from the **GitHub Actions UI** (`Run workflow`) or via GitHub CLI:
  ```bash
  gh workflow run webhook-load-test.yml -f target_url=http://localhost:9002 -f load_mode=rate -f rate=20 -f duration=30s
  ```
- Boots Docker Compose with `MOCK_LLM=true` and synthetic test credentials, runs `load-tests/webhook.k6.js` at the configured rate, enforces p95/error-rate thresholds, and tears down all containers.
