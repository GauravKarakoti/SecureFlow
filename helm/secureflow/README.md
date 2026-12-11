# SecureFlow Kubernetes Helm Chart

Official Helm chart for deploying and scaling **SecureFlow** — the AI-powered security scanner and developer workflow platform — in a Kubernetes cluster.

---

## Architecture Overview

This chart provisions and orchestrates the complete SecureFlow topology:

- **Next.js App Server (`app`)**: Handles Mission Control web UI, REST APIs, OAuth/Auth.js flows, and GitHub webhook ingestion on port `9002`.
- **BullMQ Workers (`worker`)**: Asynchronous worker pool processing high-throughput vulnerability scanning, SBOM generation, outbound notifications, and dead-letter queue retries.
- **Database Migrations (`migration`)**: Automated Pre-install / Pre-upgrade Helm hook executing `prisma migrate deploy`.
- **Data Retention (`retention`)**: Scheduled Kubernetes `CronJob` executing retention policies.
- **Data Persistence**:
  - **PostgreSQL**: In-cluster StatefulSet or connection to external managed PostgreSQL (AWS RDS, Neon, Cloud SQL).
  - **Redis**: In-cluster StatefulSet or connection to external Redis (AWS ElastiCache, Upstash).
- **Ingress & TLS**: NGINX / Traefik Ingress with automated TLS certificate management (Cert-Manager).
- **Horizontal Pod Autoscaling (HPA)**: Independent autoscaling for web frontend and worker nodes based on CPU and memory utilization.

---

## Quickstart

### Worker & App egress isolation & hardening (#1755, #1767, #2505)

When `networkPolicy.enabled: true` is set, the chart enforces **default-deny** egress policies for both Next.js app pods (`*-app-egress`, controlled by `networkPolicy.appEgress.enabled`) and backend worker pods (`*-worker-egress`), blocking all outbound external connections unless explicitly whitelisted.

By default, app and worker pods retain outbound access only to:
1. **Cluster DNS**: UDP/TCP port `53` to the configured DNS namespace and pod selector (`kube-system` / `k8s-app: kube-dns`).
2. **In-Cluster PostgreSQL**: TCP port `5432` (automatically permitted when `postgresql.enabled: true`).
3. **In-Cluster Redis**: TCP port `6379` (automatically permitted when `redis.enabled: true`).

All other outbound traffic — including arbitrary internet destinations, cloud instance metadata services (`169.254.169.254/32`, `168.63.129.16/32`), and internal private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) — is strictly dropped by the CNI.

To allow app and worker pods to reach an external Database, GitHub, and Groq (plus custom endpoints on workers via `networkPolicy.workerEgress.whitelistedEndpoints`), configure `networkPolicy.egress`:

```yaml
networkPolicy:
  enabled: true
  appEgress:
    enabled: true
  egress:
    dbCIDRs:
      - "10.0.10.0/24" # Optional external VPC PostgreSQL subnet
    dbPorts: [5432]
    githubCIDRs:
      - "140.82.112.0/20" # GitHub API / OAuth public CIDRs
    githubPorts: [443]
    groqCIDRs:
      - "104.18.0.0/20" # Groq API public CIDRs
    groqPorts: [443]
  workerEgress:
    # Explicitly whitelisted external API endpoints
    whitelistedEndpoints:
      - name: llm-providers
        description: "Inference endpoints for AI vulnerability explanations (Groq, OpenAI)"
        cidrs:
          - "104.18.0.0/20" # Example: Cloudflare CDN CIDR for api.groq.com
        ports: [443]

      - name: container-registries
        description: "Registries for image layer extraction and SBOM generation (GHCR, Docker Hub)"
        cidrs:
          - "140.82.112.0/20" # Example: GitHub CIDR for ghcr.io
        ports: [443]

      - name: github-api
        description: "GitHub REST API and raw file diff downloads"
        cidrs:
          - "140.82.112.0/20"
        ports: [443]

    # Additional custom Kubernetes egress rules (e.g. for external VPC databases or proxies)
    extraEgressRules:
      - to:
          - ipBlock:
              cidr: "10.0.10.0/24" # Private VPC database subnet
        ports:
          - protocol: TCP
            port: 5432

    # Cluster DNS service configuration
    dns:
      namespace: kube-system
      podLabels:
        k8s-app: kube-dns
      ports: [53]
```

### Required Egress Traffic Rules Reference

The following table summarizes the egress traffic destinations required by SecureFlow worker pods for standard and enterprise operations:

| Destination / Service | Purpose | Protocol / Port | Configuration Parameter | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Cluster DNS** (`CoreDNS` / `kube-dns`) | Hostname resolution for external and internal services | UDP/TCP `53` | `networkPolicy.workerEgress.dns` | Must match your Kubernetes distribution's DNS namespace and pod labels (e.g., `coredns` in EKS/k3s). |
| **In-Cluster PostgreSQL** | Audit logs, policies, findings | TCP `5432` | `postgresql.enabled: true` | Automatically permitted to same-release PostgreSQL StatefulSet. |
| **In-Cluster Redis** | Asynchronous scan queues & state | TCP `6379` | `redis.enabled: true` | Automatically permitted to same-release Redis StatefulSet. |
| **External Managed PostgreSQL** | AWS RDS, Neon, Google Cloud SQL | TCP `5432` | `networkPolicy.workerEgress.extraEgressRules` | Required when `postgresql.enabled: false`. Scope CIDR to your private database subnet. |
| **External Managed Redis** | AWS ElastiCache, Upstash, Redis Cloud | TCP `6379` / `6380` (TLS) | `networkPolicy.workerEgress.extraEgressRules` | Required when `redis.enabled: false`. Scope CIDR to your private cache subnet. |
| **LLM Inference Providers** | The Professor AI security engine (Groq, OpenAI, Anthropic) | TCP `443` | `workerEgress.whitelistedEndpoints` | Whitelist provider IP ranges (e.g. Cloudflare IP blocks for Groq `api.groq.com`). |
| **Container Image Registries** | Container image layer scanning and SBOM generation (GHCR, Docker Hub, ECR) | TCP `443` | `workerEgress.whitelistedEndpoints` | Whitelist registry IP ranges (e.g. GitHub IP meta for `ghcr.io`, Docker Hub IPs). |
| **GitHub API & Git Content** | Webhook verification, PR diffs, commit checks, security alerts | TCP `443` | `workerEgress.whitelistedEndpoints` | Whitelist ranges from [GitHub Meta API](https://api.github.com/meta) (`api`, `git`, `web`). |
| **Outbound Webhooks** | High-severity finding notifications (Slack, Discord, custom SIEM) | TCP `443` | `workerEgress.whitelistedEndpoints` | Whitelist notification gateway IPs when webhook alerts are enabled. |

> **Security Note:** Kubernetes `NetworkPolicy` operates on Layer 3 / Layer 4 (IP addresses and CIDR blocks), not DNS domain names (FQDNs). 
> - Always specify the narrowest stable public IPv4 CIDRs available. 
> - The chart's template compiler automatically validates CIDR formats and **strictly rejects** attempts to whitelist private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) or cloud metadata (`169.254.169.254/32`, `168.63.129.16/32`) addresses in `whitelistedEndpoints`.
> - If your organization utilizes dynamic IP endpoints or requires domain-level (FQDN) filtering, deploy an egress proxy (e.g., Envoy, Squid) or a CNI with L7 egress policy support (e.g., Cilium `CiliumNetworkPolicy`, Calico GlobalNetworkPolicy).

Enforcement requires a NetworkPolicy-capable CNI (e.g., Calico, Cilium, AWS VPC CNI with network policies enabled, Azure NPM). Kubernetes policies are additive: audit any cluster-wide default policies to ensure worker isolation is not unintentionally weakened. Rendered-chart tests verify configuration syntax, schema conformance, and selector contracts. See upstream [Kubernetes NetworkPolicy documentation](https://kubernetes.io/docs/concepts/services-networking/network-policies/).

### 1. Add and inspect the chart

```bash
cd helm/secureflow
```

### 2. Install in development / standalone mode (with in-cluster Postgres & Redis)

Generate a secure random authentication secret and pass it to Helm:

```bash
AUTH_SECRET=$(openssl rand -base64 32)

helm install secureflow ./helm/secureflow \
  --set secrets.authSecret="${AUTH_SECRET}" \
  --set secrets.groqApiKey="gsk_your_groq_api_key"
```

> **Note:** A secure `secrets.authSecret` or `secrets.existingSecret` is mandatory. The chart rejects empty secrets and known placeholder values (such as `changeme*`).

### 3. Verify deployment

```bash
kubectl get pods -l "app.kubernetes.io/instance=secureflow"
```

---

## Production Deployment Configuration

For enterprise production deployments, it is recommended to connect to external managed database and Redis services and enable Ingress with TLS:

Create a `production-values.yaml`:

```yaml
app:
  replicaCount: 3
  resources:
    limits:
      cpu: 2000m
      memory: 2048Mi
    requests:
      cpu: 500m
      memory: 1024Mi
  autoscaling:
    enabled: true
    minReplicas: 3
    maxReplicas: 15
    targetCPUUtilizationPercentage: 75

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
  autoscaling:
    enabled: true
    minReplicas: 4
    maxReplicas: 20
    targetCPUUtilizationPercentage: 80

ingress:
  enabled: true
  className: "nginx"
  annotations:
    cert-manager.io/cluster-issuer: "letsencrypt-prod"
    nginx.ingress.kubernetes.io/proxy-body-size: "10m"
  hosts:
    - host: secureflow.yourdomain.com
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: secureflow-tls-cert
      hosts:
        - secureflow.yourdomain.com

config:
  authUrl: "https://secureflow.yourdomain.com"
  nextPublicAppUrl: "https://secureflow.yourdomain.com"
  logLevel: "info"

secrets:
  existingSecret: "secureflow-enterprise-secrets"

# Disable in-cluster Postgres and point to managed RDS/Neon
postgresql:
  enabled: false
  external:
    host: "postgres.internal.yourdomain.com"
    port: 5432
    database: "secureflow_prod"
    username: "secureflow_user"
    password: "your-db-password"
    sslmode: "require"

# Disable in-cluster Redis and point to managed ElastiCache/Redis
redis:
  enabled: false
  external:
    url: "rediss://:your-redis-password@redis.internal.yourdomain.com:6379/0"

# Enforce least-privilege network policies & worker egress hardening (#1767)
networkPolicy:
  enabled: true
  workerEgress:
    whitelistedEndpoints:
      - name: llm-providers
        description: "Groq / OpenAI inference API endpoints for AI scanning"
        cidrs:
          - "104.18.0.0/20"
        ports: [443]
      - name: container-registries
        description: "Container registries for vulnerability and SBOM analysis (GHCR, Docker Hub)"
        cidrs:
          - "140.82.112.0/20"
        ports: [443]
      - name: github-api
        description: "GitHub API and raw blob fetching for PR analysis"
        cidrs:
          - "140.82.112.0/20"
        ports: [443]
    # Allow worker egress to private VPC managed database and Redis subnets
    extraEgressRules:
      - to:
          - ipBlock:
              cidr: "10.0.10.0/24" # Private VPC subnet for external PostgreSQL and Redis
        ports:
          - protocol: TCP
            port: 5432
          - protocol: TCP
            port: 6379
```

Apply the deployment:

```bash
helm upgrade --install secureflow ./helm/secureflow -f production-values.yaml
```

---

## Configuration Reference

The chart's [`values.schema.json`](./values.schema.json) validates the merged values during
`helm lint`, `helm template`, `helm install`, and `helm upgrade`. Editors that support
YAML language server schemas can also use it for completion and type hints. Add
`# yaml-language-server: $schema=./helm/secureflow/values.schema.json` to the first
line of a values override file in the repository root; adjust the relative path
if the file is elsewhere.

The chart creates a single application Service (`*-app`). That Service also
carries the `secureflow-metrics: "true"` label and the named port
`service.portName`, which the optional ServiceMonitor selects, so each app pod
is scraped once. The Service type and port come from `app.service.*`.

| Parameter                    | Type    | Description                                     | Default          |
| ---------------------------- | ------- | ----------------------------------------------- | ---------------- |
| `app.replicaCount`           | `integer` | Number of Next.js app replicas                  | `2`              |
| `app.image.repository`       | `string`  | Next.js container image repository              | `secureflow/app` |
| `app.image.tag`              | `string`  | Next.js container image tag override            | `""`             |
| `app.image.pullPolicy`       | `string`  | Next.js container image pull policy             | `IfNotPresent`   |
| `app.service.type`           | `string`  | Kubernetes Service type for the app             | `ClusterIP`      |
| `app.service.port`           | `integer` | Application service port                        | `9002`           |
| `service.portName`           | `string`  | Port name of the application Service, selected by ServiceMonitor | `http`           |
| `app.autoscaling.enabled`    | `boolean` | Enable HorizontalPodAutoscaler for app          | `false`          |
| `app.autoscaling.minReplicas` | `integer` | Minimum app replicas managed by HPA            | `2`              |
| `app.autoscaling.maxReplicas` | `integer` | Maximum app replicas managed by HPA            | `10`             |
| `app.autoscaling.targetCPUUtilizationPercentage` | `integer` | Target average CPU utilization percentage for app HPA | `80` |
| `app.autoscaling.targetMemoryUtilizationPercentage` | `integer` | Target average memory utilization percentage for app HPA | `80` |
| `app.podDisruptionBudget.enabled`    | `boolean` | Enable PodDisruptionBudget for app              | `false`          |
| `app.podDisruptionBudget.minAvailable` | `integer/string` | Minimum available app replicas during voluntary disruptions | `1` |
| `app.podDisruptionBudget.maxUnavailable` | `integer/string` | Maximum unavailable app replicas during voluntary disruptions | *(unset)* |
| `app.resources.requests`     | `object`  | Enforced CPU and memory requests for app container | `cpu: 250m, memory: 512Mi, ephemeral-storage: 512Mi` |
| `app.resources.limits`       | `object`  | Enforced CPU and memory limits for app container   | `cpu: 1000m, memory: 1024Mi, ephemeral-storage: 2Gi` |
| `worker.enabled`             | `boolean` | Enable background queue workers                 | `true`           |
| `worker.replicaCount`        | `integer` | Number of worker replicas                       | `2`              |
| `worker.image.repository`    | `string`  | Worker container image repository               | `secureflow/worker` |
| `worker.image.tag`           | `string`  | Worker container image tag override             | `""`             |
| `worker.concurrency`         | `integer` | Scan concurrency per worker                     | `5`              |
| `worker.resources.requests`  | `object`  | Enforced CPU and memory requests for worker container (OOM protection during heavy AST/SBOM scans) | `cpu: 500m, memory: 1Gi, ephemeral-storage: 2Gi` |
| `worker.resources.limits`    | `object`  | Enforced CPU and memory limits for worker container | `cpu: 2000m, memory: 2Gi, ephemeral-storage: 10Gi` |
| `worker.autoscaling.enabled` | `boolean` | Enable HorizontalPodAutoscaler for workers      | `false`          |
| `worker.autoscaling.minReplicas` | `integer` | Minimum worker replicas managed by HPA        | `2`              |
| `worker.autoscaling.maxReplicas` | `integer` | Maximum worker replicas managed by HPA        | `10`             |
| `worker.autoscaling.targetCPUUtilizationPercentage` | `integer` | Target average CPU utilization percentage for worker HPA | `80` |
| `worker.autoscaling.targetMemoryUtilizationPercentage` | `integer` | Target average memory utilization percentage for worker HPA | `80` |
| `worker.autoscaling.queueTrigger.enabled` | `boolean` | Enable queue-depth external metric HPA trigger for BullMQ queues (#1797) | `false` |
| `worker.autoscaling.queueTrigger.metricName` | `string`  | Metric name for BullMQ queue length external metric | `secureflow_bullmq_scan_queue_waiting` |
| `worker.autoscaling.queueTrigger.targetAverageValue` | `integer/string` | Target queue waiting jobs threshold for triggering scale out | `10` |
| `worker.autoscaling.queueTrigger.metricType` | `string`  | Target metric type (`Value` or `AverageValue`) | `Value` |
| `worker.localInference.enabled` | `boolean` | Enable local AI inference with VRAM limits and concurrency controls (#1797) | `false` |
| `worker.localInference.url`  | `string`  | Endpoint URL of local LLM inference server (Ollama / vLLM) | `http://ollama.ai.svc.cluster.local:11434/v1` |
| `worker.localInference.model` | `string`  | Default local inference model ID | `llama3` |
| `worker.localInference.fallbackModels` | `string` | Comma-separated list of fallback local models during VRAM pressure | `llama3.2:3b,llama3.2:1b` |
| `worker.localInference.vramConcurrencyThreshold` | `integer` | Maximum concurrent local inference generations before queueing/failover | `1` |
| `worker.localInference.maxQueueWaitMs` | `integer` | Maximum milliseconds to wait in local inference semaphore queue | `30000` |
| `worker.localInference.resources.limits` | `object` | Hardware accelerator / GPU resource limits for worker inference pods | `nvidia.com/gpu: 1` |
| `worker.localInference.resources.requests` | `object` | Hardware accelerator / GPU resource requests for worker inference pods | `nvidia.com/gpu: 1` |
| `worker.podDisruptionBudget.enabled` | `boolean` | Enable PodDisruptionBudget for workers          | `false`          |
| `worker.podDisruptionBudget.minAvailable` | `integer/string` | Minimum available worker replicas during voluntary disruptions | `1` |
| `worker.podDisruptionBudget.maxUnavailable` | `integer/string` | Maximum unavailable worker replicas during voluntary disruptions | *(unset)* |
| `worker.terminationGracePeriodSeconds` | `integer` | Pod termination grace period in seconds (default 35s, worker shutdown 25s) | `35` |
| `worker.lifecycle`           | `object`  | Container lifecycle hooks (e.g. preStop sleep to allow endpoint draining) | `preStop: exec: command: ["/bin/sh", "-c", "sleep 2"]` |
| `worker.affinity`            | `object`  | Node affinity and pod anti-affinity rules for workers | *(preconfigured for worker/compute nodes)* |
| `resourceQuota.enabled`      | `boolean` | Enable Kubernetes namespace ResourceQuota budget | `true`           |
| `resourceQuota.hard`         | `object`  | Hard compute and object limits for the namespace | *(4 CPU / 8Gi req, 8 CPU / 16Gi limit)* |
| `limitRange.enabled`         | `boolean` | Enable Kubernetes LimitRange for default container bounds | `true`           |
| `limitRange.limits`          | `array`   | Default requests, default limits, min and max bounds for containers | *(preconfigured defaults)* |
| `migration.enabled`          | `boolean` | Enable automated database schema migration hook | `true`           |
| `retention.enabled`          | `boolean` | Enable scheduled data retention cleanup CronJob | `true`           |
| `retention.schedule`         | `string`  | Cron schedule for data retention                | `0 2 * * *`      |
| `ingress.enabled`            | `boolean` | Enable Ingress resource                         | `false`          |
| `ingress.className`          | `string`  | Ingress controller class name                   | `nginx`          |
| `ingress.annotations`        | `object`  | Optional annotations applied to Ingress metadata (e.g., cert-manager, controller hints) | `{}` |
| `ingress.hosts`              | `array`   | Host and path routing rules forwarding traffic to the app Service | `[{ host: secureflow.example.com, paths: [{ path: /, pathType: Prefix }] }]` |
| `ingress.tls`                | `array`   | TLS termination entries (`secretName` and `hosts`) | `[]`           |
| `secrets.existingSecret`     | `string`  | Name of pre-existing Kubernetes Secret holding credentials (disables chart-managed Secret creation) | `""` |
| `secrets.authSecret`         | `string`  | Authentication secret for NextAuth session JWTs (required if `existingSecret`, `externalSecrets.enabled`, and `sealedSecrets.enabled` are unset) | `""` |
| `secrets.groqApiKey`         | `string`  | Inline Groq API key when managing the chart Secret directly | `""` |
| `secrets.githubAppId`        | `string`  | Inline GitHub App ID when managing the chart Secret directly | `""` |
| `secrets.githubWebhookSecret` | `string` | Inline GitHub webhook HMAC secret when managing the chart Secret directly | `""` |
| `secrets.githubPrivateKey`   | `string`  | Inline GitHub App PEM private key when managing the chart Secret directly | `""` |
| `secrets.githubClientId`     | `string`  | Inline GitHub OAuth Client ID when managing the chart Secret directly | `""` |
| `secrets.githubClientSecret` | `string`  | Inline GitHub OAuth Client Secret when managing the chart Secret directly | `""` |
| `secrets.armoriqApiKey`      | `string`  | Inline ArmorIQ API key when managing the chart Secret directly | `""` |
| `externalSecrets.enabled`    | `boolean` | Render an External Secrets Operator `ExternalSecret` instead of an inline Secret | `false` |
| `externalSecrets.annotations` | `object` | Additional annotations on the `ExternalSecret` metadata | `{}`     |
| `externalSecrets.refreshInterval` | `string` | Sync interval for External Secrets Operator | `"1h"`           |
| `externalSecrets.secretStoreRef.name` | `string` | Name of the `SecretStore` or `ClusterSecretStore` | `"vault-backend"` |
| `externalSecrets.secretStoreRef.kind` | `string` | External Secrets store kind (`SecretStore` or `ClusterSecretStore`) | `"SecretStore"` |
| `externalSecrets.target.creationPolicy` | `string` | Target Secret ownership policy (`Owner`, `Orphan`, `Merge`, `None`) | `"Owner"` |
| `externalSecrets.data`       | `array`   | Explicit remote key-to-secret-key mappings for `ExternalSecret` | `[]` |
| `externalSecrets.dataFrom`   | `array`   | Bulk extraction rules for `ExternalSecret`      | `[]`             |
| `sealedSecrets.enabled`      | `boolean` | Render a Bitnami `SealedSecret` instead of an inline Secret | `false` |
| `sealedSecrets.annotations`  | `object`  | Additional annotations on the `SealedSecret` metadata | `{}`       |
| `sealedSecrets.encryptedData` | `object` | Encrypted secret values produced by `kubeseal` | `{}`             |
| `networkPolicy.enabled`      | `boolean` | Enable Kubernetes NetworkPolicies to enforce least-privilege ingress to postgresql/redis and default-deny app/worker egress | `false`          |
| `networkPolicy.appEgress.enabled` | `boolean` | Enable default-deny egress NetworkPolicy for Next.js app pods when `networkPolicy.enabled` is true | `true` |
| `networkPolicy.appEgress.extraEgressRules` | `array` | Additional custom Kubernetes NetworkPolicy egress rule definitions for app pods | `[]` |
| `networkPolicy.egress.dbCIDRs` | `array` | External database IPv4 CIDRs allowed for app and worker pods | `[]` |
| `networkPolicy.egress.dbPorts` | `array` | TCP destination ports permitted for `networkPolicy.egress.dbCIDRs` | `[5432]` |
| `networkPolicy.egress.githubCIDRs` | `array` | GitHub API/OAuth public IPv4 CIDRs allowed for app and worker pods | `[]` |
| `networkPolicy.egress.githubPorts` | `array` | TCP destination ports permitted for `networkPolicy.egress.githubCIDRs` | `[443]` |
| `networkPolicy.egress.groqCIDRs` | `array` | Groq AI inference public IPv4 CIDRs allowed for app and worker pods | `[]` |
| `networkPolicy.egress.groqPorts` | `array` | TCP destination ports permitted for `networkPolicy.egress.groqCIDRs` | `[443]` |
| `networkPolicy.workerEgress.whitelistedEndpoints` | `array` | Explicitly whitelisted external API endpoints with `name`, `cidrs`, `ports`, and optional `description` | `[]` |
| `networkPolicy.workerEgress.extraEgressRules` | `array` | Additional custom Kubernetes NetworkPolicy egress rule definitions | `[]` |
| `networkPolicy.workerEgress.externalCIDRs` | `array` | Public IPv4 CIDRs allowed for external worker egress (legacy flat format) | `[]` |
| `networkPolicy.workerEgress.externalPorts` | `array` | TCP destination ports permitted for `externalCIDRs` | `[443]` |
| `networkPolicy.workerEgress.dns.namespace` | `string` | Namespace of the cluster DNS service | `kube-system` |
| `networkPolicy.workerEgress.dns.podLabels` | `object` | Pod selector labels for the cluster DNS service | `k8s-app: kube-dns` |
| `networkPolicy.workerEgress.dns.ports` | `array` | Ports permitted for DNS resolution queries (UDP and TCP) | `[53]` |
| `postgresql.enabled`         | `boolean` | Deploy in-cluster PostgreSQL StatefulSet        | `true`           |
| `postgresql.podDisruptionBudget.enabled` | `boolean` | Enable PodDisruptionBudget for PostgreSQL   | `false`          |
| `postgresql.external.host`   | `string`  | Hostname of external PostgreSQL instance        | `""`             |
| `postgresql.external.existingSecret` | `string` | Pre-existing Secret providing `DATABASE_URL` when `postgresql.enabled` is `false` | `""` |
| `postgresql.external.existingSecretKey` | `string` | Key inside `postgresql.external.existingSecret` containing `DATABASE_URL` | `"DATABASE_URL"` |
| `redis.enabled`              | `boolean` | Deploy in-cluster Redis StatefulSet             | `true`           |
| `redis.podDisruptionBudget.enabled` | `boolean` | Enable PodDisruptionBudget for Redis            | `false`          |
| `redis.external.url`         | `string`  | Connection URI for external Redis instance      | `""`             |
| `redis.external.existingSecret` | `string` | Pre-existing Secret providing `REDIS_URL` when `redis.enabled` is `false` | `""` |
| `redis.external.existingSecretKey` | `string` | Key inside `redis.external.existingSecret` containing `REDIS_URL` | `"REDIS_URL"` |

---

## Troubleshooting & Verification

- **Check Pod Status**:
  ```bash
  kubectl get pods -l "app.kubernetes.io/instance=secureflow"
  ```
- **Check Network Policies**:
  ```bash
  kubectl get networkpolicy -l "app.kubernetes.io/instance=secureflow"
  ```
- **Inspect Web Logs**:
  ```bash
  kubectl logs -f -l "app.kubernetes.io/component=app"
  ```
- **Inspect Queue Worker Logs**:
  ```bash
  kubectl logs -f -l "app.kubernetes.io/component=worker"
  ```
- **Inspect Migration Job Status**:
  ```bash
  kubectl get jobs -l "app.kubernetes.io/component=migration"
  ```
