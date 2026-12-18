# SecureFlow Deployment & Egress Hardening Guide

This guide documents production deployment architecture, security hardening practices, and the required network egress rules for running **SecureFlow** in enterprise Kubernetes environments.

---

## 1. Architecture & Network Topology

SecureFlow orchestrates multiple decoupled services in a production Kubernetes cluster:

- **App Server (`app`)**: Next.js App Router providing web dashboard, REST APIs, and webhook ingress.
- **Backend Queue Workers (`worker`)**: Asynchronous worker pool processing static AST security analysis, SBOM generation, container vulnerability checks, LLM reasoning, and GitHub status synchronization.
- **Database Migrations (`migration`)**: Helm lifecycle hook running Prisma schema migrations.
- **Data Retention (`retention`)**: Kubernetes CronJob purging expired scan logs and telemetry.
- **Data Persistence**: PostgreSQL (in-cluster StatefulSet or managed RDS/Neon) and Redis (in-cluster StatefulSet or managed ElastiCache).

```
                      ┌──────────────────────┐
                      │    Ingress / TLS     │
                      └──────────┬───────────┘
                                 │
                     ┌───────────▼───────────┐
                     │   App Pods (Next.js)  │
                     └─────┬───────────┬─────┘
                           │           │
                   Enqueues│           │Audit Logs
                           ▼           ▼
        ┌─────────────────────┐     ┌─────────────────────┐
        │   Redis Queue / DB  │     │   PostgreSQL DB     │
        └──────────▲──────────┘     └──────────▲──────────┘
                   │                           │
                   │Dequeues Jobs              │Persists Findings
                   │                           │
             ┌─────┴───────────────────────────┴─────┐
             │         Worker Pods (BullMQ)          │
             │   (Hardened Egress NetworkPolicy)     │
             └───────────────────┬───────────────────┘
                                 │
           Default Deny Egress Except Whitelisted Endpoints
                                 │
         ┌───────────────────────┼───────────────────────┐
         │ (TCP 443)             │ (TCP 443)             │ (UDP/TCP 53)
         ▼                       ▼                       ▼
┌──────────────────┐   ┌──────────────────┐   ┌──────────────────┐
│  LLM Providers   │   │ Container / OCI  │   │   Cluster DNS    │
│  (Groq, OpenAI)  │   │ Registries (GHCR)│   │   (CoreDNS)      │
└──────────────────┘   └──────────────────┘   └──────────────────┘
```

---

## 2. Worker Egress Hardening & Default-Deny Policy

In standard Kubernetes installations, pod egress traffic is unrestricted by default (`allow-all`). If a container dependency or scanning job is exploited, unrestricted egress presents severe risks:

- Malicious exfiltration of source code or scanned repository secrets.
- Communication with Command and Control (C2) servers.
- Probing internal cluster services and cloud provider instance metadata endpoints (`169.254.169.254`).

To eliminate these attack vectors, SecureFlow implements a **Zero-Trust Default-Deny Egress NetworkPolicy** for worker pods (`*-worker-egress`):

- All outbound traffic to public IP addresses and external networks is blocked by default.
- Worker pods can only communicate with internal cluster DNS and explicitly whitelisted API destinations.
- Cloud metadata endpoints (`169.254.169.254/32`, `168.63.129.16/32`) and private RFC 1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are strictly blocked and cannot be allowed via public egress blocks.

---

## 3. Required Egress Traffic Rules Reference

When deploying SecureFlow with `networkPolicy.enabled: true`, operators must configure the following egress rules depending on enabled features:

| Target Destination                       | Purpose                                                   | Protocol & Port     | Helm Configuration Parameter        | Destination CIDR Notes                                                                   |
| :--------------------------------------- | :-------------------------------------------------------- | :------------------ | :---------------------------------- | :--------------------------------------------------------------------------------------- |
| **Cluster DNS** (`kube-dns` / `CoreDNS`) | Resolves domain names for internal and external endpoints | UDP & TCP `53`      | `networkPolicy.workerEgress.dns`    | Targets `kube-system` namespace with label `k8s-app: kube-dns` (or your CNI DNS labels). |
| **In-Cluster PostgreSQL**                | Internal database state & audit logs                      | TCP `5432`          | `postgresql.enabled: true`          | Automatically permitted to same-release PostgreSQL StatefulSet.                          |
| **In-Cluster Redis**                     | Asynchronous job queues                                   | TCP `6379`          | `redis.enabled: true`               | Automatically permitted to same-release Redis StatefulSet.                               |
| **LLM Inference Providers**              | The Professor AI security engine (Groq, OpenAI)           | TCP `443`           | `workerEgress.whitelistedEndpoints` | Groq `api.groq.com` (Cloudflare CDN CIDRs) or OpenAI `api.openai.com`.                   |
| **Container Registries**                 | Container image layer scanning and SBOM generation        | TCP `443`, `8443`   | `workerEgress.whitelistedEndpoints` | GitHub Container Registry `ghcr.io`, Docker Hub `registry-1.docker.io`, AWS ECR, Quay.   |
| **GitHub API & VCS**                     | Webhook verification, commit checks, PR diffs             | TCP `443`           | `workerEgress.whitelistedEndpoints` | Public CIDRs from official [GitHub Meta API](https://api.github.com/meta).               |
| **Managed Cloud DB (VPC)**               | AWS RDS, Neon, Cloud SQL                                  | TCP `5432`          | `workerEgress.extraEgressRules`     | Private database subnet CIDR within the VPC.                                             |
| **Managed Cloud Cache (VPC)**            | AWS ElastiCache, Upstash                                  | TCP `6379` / `6380` | `workerEgress.extraEgressRules`     | Private cache subnet CIDR within the VPC.                                                |
| **Outbound Webhooks**                    | High-severity finding notifications (Slack, Discord)      | TCP `443`           | `workerEgress.whitelistedEndpoints` | Notification gateway IP ranges.                                                          |

---

## 4. Production Helm Configuration Example

Create a hardened `production-values.yaml`:

```yaml
# Helm values for hardened production deployment
app:
  replicaCount: 3
  resources:
    limits:
      cpu: 2000m
      memory: 2048Mi
    requests:
      cpu: 500m
      memory: 1024Mi

worker:
  replicaCount: 4
  concurrency: 10
  resources:
    limits:
      cpu: 2000m
      memory: 2048Mi
    requests:
      cpu: 500m
      memory: 1024Mi
  # BullMQ queue-based autoscaling (#1797)
  autoscaling:
    enabled: true
    minReplicas: 2
    maxReplicas: 12
    queueTrigger:
      enabled: true
      metricName: secureflow_bullmq_scan_queue_waiting
      targetAverageValue: 15
      metricType: Value
  # Optional local AI inference and GPU resource allocation (#1797)
  localInference:
    enabled: true
    url: "http://ollama.ai.svc.cluster.local:11434/v1"
    model: "llama3"
    fallbackModels: "llama3.2:3b,llama3.2:1b"
    vramConcurrencyThreshold: 2
    maxQueueWaitMs: 30000
    resources:
      limits:
        nvidia.com/gpu: 1
      requests:
        nvidia.com/gpu: 1

# External managed infrastructure
postgresql:
  enabled: false
  external:
    host: "postgres.internal.vpc.local"
    port: 5432
    database: "secureflow_prod"
    username: "secureflow_user"

redis:
  enabled: false
  external:
    url: "rediss://:auth@redis.internal.vpc.local:6379/0"

# Tightened NetworkPolicy configurations (#1767)
networkPolicy:
  enabled: true
  workerEgress:
    whitelistedEndpoints:
      - name: llm-providers
        description: "Groq / OpenAI API endpoints for AI security analysis"
        cidrs:
          - "104.18.0.0/20" # Cloudflare range for api.groq.com
        ports: [443]

      - name: container-registries
        description: "Container registries for SBOM and vulnerability inspection"
        cidrs:
          - "140.82.112.0/20" # GitHub CIDR for ghcr.io
        ports: [443]

      - name: github-api
        description: "GitHub API and raw blob fetching for PR diffs"
        cidrs:
          - "140.82.112.0/20"
        ports: [443]

    # Allow worker access to private VPC database and cache subnets
    extraEgressRules:
      - to:
          - ipBlock:
              cidr: "10.0.10.0/24"
        ports:
          - protocol: TCP
            port: 5432
          - protocol: TCP
            port: 6379

    dns:
      namespace: kube-system
      podLabels:
        k8s-app: kube-dns
      ports: [53]
```

Deploy or upgrade the Helm release:

```bash
helm upgrade --install secureflow ./helm/secureflow -f production-values.yaml
```

---

## 5. Verification & Diagnostics

1. **Verify NetworkPolicies are applied**:

   ```bash
   kubectl get networkpolicy -l "app.kubernetes.io/instance=secureflow"
   ```

2. **Inspect worker egress rules**:

   ```bash
   kubectl describe networkpolicy <release-name>-worker-egress
   ```

3. **Verify blocked egress from worker pods**:

   ```bash
   # Connection to unauthorized external IP or cloud metadata service should time out:
   kubectl exec -it deployment/<release-name>-worker -- curl --connect-timeout 3 http://169.254.169.254/latest/meta-data/
   ```

4. **Verify permitted egress to whitelisted endpoints**:
   ```bash
   # Connection to whitelisted provider endpoint should succeed:
   kubectl exec -it deployment/<release-name>-worker -- curl --connect-timeout 5 https://api.groq.com/openai/v1/models
   ```

---

## 6. Maintenance & Upgrades

For step-by-step instructions on applying database migrations, pulling updated container images, verifying `/api/health` and `/api/version`, and rolling back safely in production, see the **[Safe Upgrade Guide](./upgrade.md)**.

## 7. Server & Worker Graceful Shutdown & Kubernetes Lifecycle (#1894, #2547)

During deployments, horizontal pod autoscaling scale-down, or Kubernetes node drains, both the Next.js server (`entrypoint.sh` running `exec node server.js` as PID 1 + `instrumentation.ts`) and queue worker pods (`scripts/start-worker.ts`) handle `SIGTERM` and `SIGINT` gracefully:

1. **PreStop Hook (`sleep 2`)**:
   Allows Kubernetes `kube-proxy` and ingress controllers to remove the terminating pod's endpoints from traffic routing before application shutdown begins.

2. **SIGTERM Signal & Immediate `503` Draining**:
   Upon receiving `SIGTERM` or `SIGINT`:
   - **Web Server (`src/lib/server/shutdown.ts`)**: Immediately flags the instance as shutting down. Inbound webhook routes (`/api/webhooks/github`, `/api/webhooks/gitlab`, `/api/webhooks/bitbucket`, `/api/webhooks`, `/api/webhooks/generic`) immediately respond with **`503 Service Unavailable`** (`Retry-After: 30`) so GitHub and callers retry deliveries on healthy instances, and `GET /api/ready` returns `503` (`status: "shutting_down"`).
   - **Workers (`src/lib/queue/shutdown.ts`)**: Pause BullMQ workers to stop pulling new jobs from Redis queues.
   - **Configurable Grace Period**: Waits for running in-flight scans to finish within `SHUTDOWN_GRACE_PERIOD_MS` / `SERVER_SHUTDOWN_TIMEOUT_MS` / `WORKER_SHUTDOWN_TIMEOUT_MS` (default: **25 seconds**).

3. **Unfinished Scan & Check Run Cleanup**:
   If a running scan does not complete before the shutdown grace period expires:
   - **Server Shutdown (`SIGTERM` timeout)**: Marks any unfinished in-flight scan's GitHub Check Run as `status: completed` and `conclusion: failure` with a clear shutdown message (via `postScanErrorCheckRun`), marks active `ScanJob` records as `FAILED`, and releases distributed per-PR Redis locks so scans are never left stuck as `in_progress`.
   - **Worker Pool Recovery**: Re-queues interrupted BullMQ worker jobs and releases distributed locks so another active worker can pick them up cleanly.

4. **Pod Termination Grace Period (`terminationGracePeriodSeconds: 35`)**:
   Configured in `helm/secureflow/values.yaml` with a default of **35 seconds** (or higher in custom deployments), providing a 10-second buffer over the 25-second internal grace period before Kubernetes issues `SIGKILL`.

### Configuration Settings

| Setting                                | Type    | Default                                       | Description                                                                                                          |
| -------------------------------------- | ------- | --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `SHUTDOWN_GRACE_PERIOD_MS`             | Env Var | `25000`                                       | Primary server graceful shutdown grace period (ms) to wait for running scans before marking unfinished scans failed. |
| `SERVER_SHUTDOWN_TIMEOUT_MS`           | Env Var | `25000`                                       | Fallback server shutdown timeout (ms) when `SHUTDOWN_GRACE_PERIOD_MS` is unset.                                      |
| `WORKER_SHUTDOWN_TIMEOUT_MS`           | Env Var | `25000`                                       | Worker internal grace period (ms) to wait for in-flight scans before handling interrupted jobs.                      |
| `worker.terminationGracePeriodSeconds` | Integer | `35`                                          | Kubernetes pod termination grace period in seconds.                                                                  |
| `worker.lifecycle.preStop`             | Object  | `exec: command: ["/bin/sh", "-c", "sleep 2"]` | Container lifecycle preStop command.                                                                                 |

---

## 7. File-Based Secrets Configuration (Docker Compose, Swarm & Kubernetes) (#1893)

In production environments (Kubernetes, Docker Swarm, and Docker Compose), passing sensitive credentials via plain environment variables can expose them in process listings, container inspection (`docker inspect`), and orchestrator logs. Furthermore, multi-line secrets like `GITHUB_PRIVATE_KEY` (PEM format) often suffer from corrupted newlines when serialized into single-line environment strings.

To resolve this, SecureFlow natively supports the `<NAME>_FILE` pattern across all secret variables:

- **Supported Variables**: Any secret (such as `DATABASE_URL`, `DATABASE_POOL_URL`, `GROQ_API_KEY`, `GITHUB_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET`, `GITHUB_CLIENT_SECRET`, `AUTH_SECRET`, `ARMORIQ_API_KEY`, `REDIS_URL`, `BREVO_API_KEY`, `SMTP_PASS`) accepts a companion `<NAME>_FILE` variable pointing to the file path on disk.
- **Startup Processing**: At startup, `entrypoint.sh` (for the migration and container entrypoint) and `src/lib/secret-config.ts` (for the application) read the file, trim a single trailing newline, and assign the content to the target variable.
- **Strict Mutual Exclusivity**: If both `<NAME>` and `<NAME>_FILE` are set, startup immediately terminates with an error identifying both variables. Neither variable's value is ever leaked in error messages or logs.
- **Readability & Permissions**: Missing, directory, or unreadable secret paths fail fast with a descriptive error.

### Docker Compose Self-Hosting Resilience, Limits & Redis Persistence (#2646)

For self-hosted deployments using [`docker-compose.yml`](../docker-compose.yml):

- **Restart Policy**: `db`, `redis`, and `app` set `restart: unless-stopped` so containers come back automatically after host reboots or crashes (`migrate` keeps `restart: "no"` as a one-shot migration job).
- **Redis Persistence**: `redis` mounts `redis_data:/data` and runs `redis-server --appendonly yes --appendfsync everysec --maxmemory ${REDIS_MAXMEMORY:-192mb} --maxmemory-policy noeviction`. Append-Only File (AOF) persistence ensures queued BullMQ work survives restarts, `everysec` fsync balances durability and latency, and `noeviction` avoids dropping pending jobs under memory pressure.
- **Environment-Overridable Memory Limits**: Defaults can be tuned per host without editing `docker-compose.yml`:
  - `APP_MEMORY_LIMIT` (default `1g`)
  - `DB_MEMORY_LIMIT` (default `512m`)
  - `MIGRATE_MEMORY_LIMIT` (default `512m`)
  - `REDIS_MEMORY_LIMIT` (default `256m`)
  - `REDIS_MAXMEMORY` (default `192mb` — sized below `REDIS_MEMORY_LIMIT` so AOF rewrites stay within the container limit)
- **Clean Checkout Startup**: `app` marks `.env` as optional (`required: false`) so `docker compose up` succeeds immediately from a clean checkout without failing on a missing `.env` file.

---

### Docker Compose Secrets Example

```yaml
services:
  db:
    image: postgres:16-alpine
    environment:
      POSTGRES_USER: secureflow
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
      POSTGRES_DB: secureflow
    secrets:
      - db_password
    volumes:
      - postgres_data:/var/lib/postgresql/data

  migrate:
    build:
      context: .
      dockerfile: Dockerfile
      target: migrator
    depends_on:
      db:
        condition: service_healthy
    environment:
      DATABASE_URL_FILE: /run/secrets/database_url
      DATABASE_POOL_URL_FILE: /run/secrets/database_pool_url
    secrets:
      - database_url
      - database_pool_url

  app:
    build:
      context: .
      dockerfile: Dockerfile
      target: runner
    depends_on:
      db:
        condition: service_healthy
      migrate:
        condition: service_completed_successfully
    ports:
      - "9002:9002"
    environment:
      DATABASE_URL_FILE: /run/secrets/database_url
      DATABASE_POOL_URL_FILE: /run/secrets/database_pool_url
      AUTH_SECRET_FILE: /run/secrets/auth_secret
      GROQ_API_KEY_FILE: /run/secrets/groq_api_key
      GITHUB_PRIVATE_KEY_FILE: /run/secrets/github_private_key
      GITHUB_WEBHOOK_SECRET_FILE: /run/secrets/github_webhook_secret
      GITHUB_CLIENT_SECRET_FILE: /run/secrets/github_client_secret
    secrets:
      - database_url
      - database_pool_url
      - auth_secret
      - groq_api_key
      - github_private_key
      - github_webhook_secret
      - github_client_secret

secrets:
  db_password:
    file: ./secrets/db_password.txt
  database_url:
    file: ./secrets/database_url.txt
  database_pool_url:
    file: ./secrets/database_pool_url.txt
  auth_secret:
    file: ./secrets/auth_secret.txt
  groq_api_key:
    file: ./secrets/groq_api_key.txt
  github_private_key:
    file: ./secrets/github_private_key.pem
  github_webhook_secret:
    file: ./secrets/github_webhook_secret.txt
  github_client_secret:
    file: ./secrets/github_client_secret.txt
```

### Kubernetes Secret Volume Mount & Helm Example

In Kubernetes, mount existing Secret objects as volumes and reference them using `<NAME>_FILE`:

```yaml
# Pod / Deployment container specification:
apiVersion: apps/v1
kind: Deployment
metadata:
  name: secureflow-app
spec:
  replicas: 2
  template:
    spec:
      containers:
        - name: app
          image: secureflow:latest
          env:
            - name: DATABASE_URL_FILE
              value: /etc/secrets/secureflow/DATABASE_URL
            - name: DATABASE_POOL_URL_FILE
              value: /etc/secrets/secureflow/DATABASE_POOL_URL
            - name: AUTH_SECRET_FILE
              value: /etc/secrets/secureflow/AUTH_SECRET
            - name: GROQ_API_KEY_FILE
              value: /etc/secrets/secureflow/GROQ_API_KEY
            - name: GITHUB_PRIVATE_KEY_FILE
              value: /etc/secrets/secureflow/GITHUB_PRIVATE_KEY
            - name: GITHUB_WEBHOOK_SECRET_FILE
              value: /etc/secrets/secureflow/GITHUB_WEBHOOK_SECRET
            - name: GITHUB_CLIENT_SECRET_FILE
              value: /etc/secrets/secureflow/GITHUB_CLIENT_SECRET
          volumeMounts:
            - name: mounted-secrets
              mountPath: /etc/secrets/secureflow
              readOnly: true
      volumes:
        - name: mounted-secrets
          secret:
            secretName: secureflow-production-secrets
            defaultMode: 0400
```

---

## 8. Container Image Verification & Supply Chain Security (Cosign & SLSA Provenance) (#1926)

All official SecureFlow container images published to the GitHub Container Registry (`ghcr.io/gauravkarakoti/secureflow`) are cryptographically signed using **[Sigstore Cosign](https://github.com/sigstore/cosign)** with keyless GitHub Actions OIDC identity. In addition, each release attaches a **CycloneDX Software Bill of Materials (SBOM)** and **SLSA Build Provenance** attestation directly to the image digest.

### Prerequisites

Install `cosign` (v2.0+) using [Sigstore installation instructions](https://docs.sigstore.dev/cosign/system_config/installation/):

```bash
# macOS via Homebrew
brew install cosign

# Linux
curl -O -L "https://github.com/sigstore/cosign/releases/latest/download/cosign-linux-amd64"
sudo mv cosign-linux-amd64 /usr/local/bin/cosign
sudo chmod +x /usr/local/bin/cosign
```

---

### 1. Verify Image Signature (`cosign verify`)

To verify that an image was built and published by the official SecureFlow release workflow from this repository:

```bash
cosign verify \
  --certificate-identity-regexp "^https://github\.com/GauravKarakoti/SecureFlow/\.github/workflows/docker-publish\.yml@refs/tags/v.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/gauravkarakoti/secureflow:latest
```

To verify a specific release version (e.g. `v1.2.0`):

```bash
cosign verify \
  --certificate-identity "https://github.com/GauravKarakoti/SecureFlow/.github/workflows/docker-publish.yml@refs/tags/v1.2.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/gauravkarakoti/secureflow:1.2.0
```

---

### 2. Verify and Extract CycloneDX SBOM Attestation (`cosign verify-attestation`)

To verify that the CycloneDX SBOM attestation is authentic and untampered:

```bash
cosign verify-attestation \
  --type cyclonedx \
  --certificate-identity-regexp "^https://github\.com/GauravKarakoti/SecureFlow/\.github/workflows/docker-publish\.yml@refs/tags/v.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/gauravkarakoti/secureflow:latest
```

To extract the raw CycloneDX JSON SBOM for compliance scanning (e.g. Dependency-Track, Trivy):

```bash
cosign verify-attestation \
  --type cyclonedx \
  --certificate-identity-regexp "^https://github\.com/GauravKarakoti/SecureFlow/\.github/workflows/docker-publish\.yml@refs/tags/v.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/gauravkarakoti/secureflow:latest \
  | jq -r '.payload | @base64d | fromjson | .predicate' > secureflow-sbom.cyclonedx.json
```

---

### 3. Verify SLSA Build Provenance

You can verify the SLSA build provenance attestation using either the GitHub CLI (`gh`) or `cosign`:

#### Using GitHub CLI (`gh attestation verify`):

```bash
gh attestation verify oci://ghcr.io/gauravkarakoti/secureflow:latest \
  --repo GauravKarakoti/SecureFlow
```

#### Using Cosign:

```bash
cosign verify-attestation \
  --type slsaprovenance \
  --certificate-identity-regexp "^https://github\.com/GauravKarakoti/SecureFlow/\.github/workflows/docker-publish\.yml@refs/tags/v.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/gauravkarakoti/secureflow:latest
```

---

## 9. Serverless Database Connection Pooling & Shared `PrismaClient` (#2914)

On serverless runtimes (Vercel, AWS Lambda, Cloud Run, scaled Kubernetes pods), each concurrent function instance initializes its own database driver pool. Without a transaction pooler and a single shared `PrismaClient`, traffic bursts rapidly exhaust PostgreSQL `max_connections`.

### Recommended `DATABASE_URL` and `DIRECT_URL` Settings

Configure **separate pooled and direct connection strings** so runtime queries go through PgBouncer / a managed pooler while Prisma migrations and `pg_dump` use a direct TCP connection:

```env
# Pooled runtime URL (PgBouncer / Neon Pooler / Supabase Supavisor on port 6543).
# Pass pgbouncer=true and connection_limit=1 so each serverless instance opens at most one connection slot.
DATABASE_URL="postgresql://postgres:<password>@db-pooler.example.com:6543/secureflow?pgbouncer=true&connection_limit=1&sslmode=require"

# Mirror pooled URL in DATABASE_POOL_URL when using SecureFlow's explicit pooler override:
DATABASE_POOL_URL="postgresql://postgres:<password>@db-pooler.example.com:6543/secureflow?pgbouncer=true&connection_limit=1&sslmode=require"

# Direct non-pooled PostgreSQL URL (port 5432) for Prisma migrations (`prisma migrate deploy`) and backups:
DIRECT_URL="postgresql://postgres:<password>@db-direct.example.com:5432/secureflow?sslmode=require"

# Bound per-instance pg.Pool connections in src/lib/prisma.ts (set to 1-5 on serverless platforms):
DB_POOL_MAX=1
```

> **Note:** SecureFlow's runtime pool (`src/lib/prisma.ts`) prefers `DATABASE_POOL_URL` and falls back to `DATABASE_URL`, while `prisma.config.ts` prioritizes `DIRECT_URL` (then `DATABASE_URL`) so CLI migrations never acquire session locks through a transaction-mode pooler.

### Single Shared `PrismaClient` Instance

- [`src/lib/prisma.ts`](../src/lib/prisma.ts) stores the active `PrismaClient` and `pg.Pool` singleton on `globalThis.prismaGlobal` in **both development and production** so warm serverless containers and module reloads never open duplicate pools.
- Always import `prisma` from `@/lib/prisma` — never call `new PrismaClient()` in route handlers, server actions, or worker scripts (enforced by ESLint `no-restricted-syntax` and `src/lib/prisma.test.ts`).

### Troubleshooting `too many connections` Errors

If serverless invocations fail with `FATAL: sorry, too many clients already`, `FATAL: remaining connection slots are reserved`, or pool checkout timeouts:

1. Confirm runtime traffic uses a pooled URL (`?pgbouncer=true&connection_limit=1` / `-pooler` host) via `DATABASE_POOL_URL` or `DATABASE_URL`, and lower `DB_POOL_MAX` to `1`–`5`.
2. Verify schema migrations run against the direct endpoint (`DIRECT_URL` on port `5432`), not the pooler.
3. Inspect active database connections (`pg_stat_activity`) and follow the step-by-step remediation checklist in **[Operator Runbook — Database Pooling Errors](./runbook.md#4-database-pooling-errors)**.
