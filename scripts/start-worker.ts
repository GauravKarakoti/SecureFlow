import "../src/lib/env";
import { worker } from "../src/lib/queue/worker";
import { outboundWorker } from "../src/lib/queue/outboundWorker";
import { sbomWorker } from "../src/lib/queue/sbomWorker";
import { scanWorkerPool } from "../src/lib/queue/workerPool";
import { setupWorkerSignalHandlers, resolveShutdownTimeoutMs } from "../src/lib/queue/shutdown";
import { initTracing, shutdownTracing } from "../src/lib/tracing";
import {
  describeWorkerStartup,
  planWorkerStartup,
  type WorkerStartupPlan,
} from "../src/lib/queue/scan-worker-bootstrap";
import { createDlqAutoRetryWorker } from "../src/lib/queue/dlq-auto-retry";
import { createRemediationDlqWorker } from "../src/lib/queue/remediationDlq";
import { addWebhookJob } from "../src/lib/queue/webhookQueue";
import { recoverStuckRunningScanJobs } from "../src/lib/queue/webhook-scan-job";
import {
  isWebhookIpAllowlistEnabled,
  startWebhookIpAllowlistScheduler,
} from "../src/lib/github/webhook-ip-allowlist";
import {
  isWebhookDeliveryRecoveryEnabled,
  startWebhookDeliveryRecoveryScheduler,
} from "../src/lib/webhooks/delivery-recovery";
import {
  isAuditCheckpointSchedulerEnabled,
  startAuditCheckpointScheduler,
} from "../src/lib/audit/checkpoint-job";
import express, { type Express } from "express";
import type { Server } from "http";

export function createWorkerApp(): Express {
  const app = express();
  app.get("/health", (req, res) => res.status(200).send("OK"));
  return app;
}

export interface StartWorkerOptions {
  app?: Express;
  port?: number;
  plan?: WorkerStartupPlan;
  autoListen?: boolean;
  setupSignals?: boolean;
  shutdownTimeoutMs?: number;
}

export interface StartWorkerResult {
  app: Express;
  server?: Server;
  plan: WorkerStartupPlan;
  dlqAutoRetryWorker: ReturnType<typeof createDlqAutoRetryWorker>;
  remediationDlqWorker: ReturnType<typeof createRemediationDlqWorker>;
  drain: Array<() => Promise<void> | void>;
}

export function startWorkerServer(options: StartWorkerOptions = {}): StartWorkerResult {
  const app = options.app ?? createWorkerApp();
  const plan = options.plan ?? planWorkerStartup();

  void initTracing();

  worker.on("ready", () => {
    console.log("🚀 BullMQ Worker (Inbound) successfully initialized and waiting for jobs...");
  });

  worker.on("error", (err) => {
    console.error("❌ BullMQ Worker (Inbound) Error:", err);
  });

  outboundWorker.on("ready", () => {
    console.log("🚀 BullMQ Worker (Outbound) successfully initialized and waiting for jobs...");
  });

  outboundWorker.on("error", (err) => {
    console.error("❌ BullMQ Worker (Outbound) Error:", err);
  });

  sbomWorker.on("ready", () => {
    console.log("🚀 BullMQ Worker (SBOM) successfully initialized and waiting for jobs...");
  });

  sbomWorker.on("error", (err) => {
    console.error("❌ BullMQ Worker (SBOM) Error:", err);
  });

  if (plan.scanWorkerEnabled) {
    scanWorkerPool.start(plan.scanConcurrency ?? undefined);
    console.log(`🚀 BullMQ Worker (Scans) started with concurrency=${plan.scanConcurrency}`);
  }

  const dlqAutoRetryWorker = createDlqAutoRetryWorker();
  dlqAutoRetryWorker.start();
  console.log("🔁 DLQ Auto-Retry Worker started");

  const remediationDlqWorker = createRemediationDlqWorker();
  remediationDlqWorker.start();
  console.log("🔁 Remediation DLQ Auto-Replay Worker started");

  const stopIpAllowlistScheduler = isWebhookIpAllowlistEnabled()
    ? startWebhookIpAllowlistScheduler()
    : null;
  if (stopIpAllowlistScheduler) {
    console.log("🛡️  GitHub Webhook IP Allowlist Refresh Scheduler started");
  }

  const stopWebhookRecoveryScheduler = isWebhookDeliveryRecoveryEnabled()
    ? startWebhookDeliveryRecoveryScheduler()
    : null;
  if (stopWebhookRecoveryScheduler) {
    console.log("🔁 GitHub Webhook Delivery Outage Recovery Scheduler started");
  }

  const stopAuditCheckpointScheduler = isAuditCheckpointSchedulerEnabled()
    ? startAuditCheckpointScheduler()
    : null;
  if (stopAuditCheckpointScheduler) {
    console.log("🔐 Audit Log Signed Checkpoint Scheduler started");
  }

  const recoveryIntervalMs = (() => {
    const raw = Number(process.env.SCAN_JOB_RECOVERY_INTERVAL_MS);
    return Number.isFinite(raw) && raw > 0 ? raw : 60_000;
  })();

  const runRecoverySweep = async () => {
    try {
      await recoverStuckRunningScanJobs({
        onRequeue: async (scanJob) => {
          const stored = (scanJob.payload ?? {}) as {
            event?: string | null;
            deliveryId?: string | null;
            correlationId?: string | null;
            payload?: Record<string, unknown>;
          };
          if (!stored.payload) return;
          await addWebhookJob(
            {
              scanJobId: scanJob.id,
              event: stored.event ?? undefined,
              deliveryId: stored.deliveryId ?? scanJob.deliveryId ?? undefined,
              correlationId: stored.correlationId ?? scanJob.correlationId ?? undefined,
              payload: stored.payload,
            },
            {
              jobId: `webhook-${scanJob.deliveryId || scanJob.id}-retry-${scanJob.attempts}`,
              replaceFailed: true,
            },
          );
        },
      });
    } catch (err) {
      console.error("[Worker] Stuck ScanJob recovery sweep failed:", err);
    }
  };

  void runRecoverySweep();
  const recoveryTimer = setInterval(() => {
    void runRecoverySweep();
  }, recoveryIntervalMs);
  recoveryTimer.unref?.();

  // Platforms like Render inject PORT; the keep-alive workflow pings the
  // worker's health endpoint, so binding the wrong port fails health checks.
  const envPort = Number(process.env.PORT);
  const port = options.port ?? (Number.isInteger(envPort) && envPort > 0 ? envPort : 3000);
  let server: Server | undefined;

  if (options.autoListen !== false) {
    server = app.listen(port, () => {
      console.log(`Worker running on ${port}`);
      console.log(`[Worker] ${describeWorkerStartup(plan)}`);
    });
  }

  const drain: Array<() => Promise<void> | void> = [
    ...(plan.scanWorkerEnabled ? [() => scanWorkerPool.stop()] : []),
    () => dlqAutoRetryWorker.stop(),
    () => remediationDlqWorker.stop(),
    () => {
      clearInterval(recoveryTimer);
    },
    () => shutdownTracing(),
    ...(stopIpAllowlistScheduler ? [() => stopIpAllowlistScheduler()] : []),
    ...(stopWebhookRecoveryScheduler ? [() => stopWebhookRecoveryScheduler()] : []),
    ...(stopAuditCheckpointScheduler ? [() => stopAuditCheckpointScheduler()] : []),
  ];

  if (options.setupSignals !== false) {
    setupWorkerSignalHandlers({
      workers: [worker, outboundWorker, sbomWorker],
      drain: drain as Array<() => Promise<void>>,
      timeoutMs: options.shutdownTimeoutMs ?? resolveShutdownTimeoutMs(),
      onShutdownComplete: () => {
        if (server) {
          server.close();
        }
      },
    });
  }

  return { app, server, plan, dlqAutoRetryWorker, remediationDlqWorker, drain };
}

const isMain = process.argv[1] && /start-worker(\.ts|\.js)?$/.test(process.argv[1]);
if (isMain) {
  startWorkerServer();
}
