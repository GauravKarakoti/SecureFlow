import { NextResponse } from "next/server";
import { closeQueueRedis } from "@/lib/queue/redis";
import {
  getInFlightScanCount,
  handleInterruptedScans,
  waitForInFlightScansDrain,
} from "@/lib/queue/in-flight-scans";
import { isWorkerShuttingDown } from "@/lib/queue/shutdown";
import { env } from "@/lib/env";
import { logger } from "@/lib/logger";
import {
  evaluateDrainReadiness,
  type DrainReadinessStatus,
} from "@/lib/metrics/cardinality-drain-guard";
import {
  OrderedShutdownCoordinator,
  type OrderedShutdownReport,
  type ShutdownHook,
} from "./ordered-shutdown-barrier";

export const DEFAULT_SERVER_SHUTDOWN_TIMEOUT_MS = 25_000;
export const DEFAULT_WEBHOOK_RETRY_AFTER_SECONDS = "30";

interface ServerShutdownState {
  shuttingDown: boolean;
  signal: string | null;
  startedAt: number | null;
  shutdownPromise: Promise<ServerShutdownResult> | null;
  signalHandlersRegistered: boolean;
}

const GLOBAL_SHUTDOWN_KEY = "__secureflowServerShutdownState";

function getShutdownState(): ServerShutdownState {
  const g = globalThis as unknown as Record<string, ServerShutdownState | undefined>;
  if (!g[GLOBAL_SHUTDOWN_KEY]) {
    g[GLOBAL_SHUTDOWN_KEY] = {
      shuttingDown: false,
      signal: null,
      startedAt: null,
      shutdownPromise: null,
      signalHandlersRegistered: false,
    };
  }
  return g[GLOBAL_SHUTDOWN_KEY];
}

export interface ServerShutdownOptions {
  timeoutMs?: number;
  requeueUnfinished?: boolean;
  exitOnComplete?: boolean;
  forceRegister?: boolean;
  closeServer?: () => Promise<void>;
  onBeforeDrain?: () => void | Promise<void>;
  onShutdownComplete?: (result: ServerShutdownResult) => void | Promise<void>;
  db?: {
    scanJob?: {
      updateMany?: (args: any) => Promise<unknown>;
    };
  };
}

export interface ServerShutdownResult {
  signal: string;
  timedOut: boolean;
  timeoutMs: number;
  remainingScansAtTimeout: number;
}

/**
 * Resolve graceful shutdown timeout in ms.
 * Precedence: explicit param > SHUTDOWN_GRACE_PERIOD_MS > SERVER_SHUTDOWN_TIMEOUT_MS > WORKER_SHUTDOWN_TIMEOUT_MS > 25000.
 */
export function resolveServerShutdownTimeoutMs(explicitTimeout?: number): number {
  if (
    typeof explicitTimeout === "number" &&
    Number.isFinite(explicitTimeout) &&
    explicitTimeout > 0
  ) {
    return Math.floor(explicitTimeout);
  }

  for (const key of [
    "SHUTDOWN_GRACE_PERIOD_MS",
    "SERVER_SHUTDOWN_TIMEOUT_MS",
    "WORKER_SHUTDOWN_TIMEOUT_MS",
  ] as const) {
    const raw = env[key]?.trim();
    if (!raw) continue;
    const parsed = Number.parseInt(raw, 10);
    if (Number.isFinite(parsed) && parsed > 0) {
      return parsed;
    }
  }

  return DEFAULT_SERVER_SHUTDOWN_TIMEOUT_MS;
}

/**
 * Return true when the server process (or co-located worker) has begun shutting down.
 */
export function isServerShuttingDown(): boolean {
  return getShutdownState().shuttingDown || isWorkerShuttingDown();
}

/**
 * Immediately flag the server as shutting down so new webhooks reject with 503.
 */
export function beginServerShutdown(signal: string = "SIGTERM"): void {
  const state = getShutdownState();
  state.shuttingDown = true;
  if (!state.signal) {
    state.signal = signal;
    state.startedAt = Date.now();
  }
}

/**
 * Reset server shutdown state (intended for unit/integration tests).
 */
export function resetServerShutdownState(): void {
  const state = getShutdownState();
  state.shuttingDown = false;
  state.signal = null;
  state.startedAt = null;
  state.shutdownPromise = null;
  state.signalHandlersRegistered = false;
}

/**
 * Standard 503 Service Unavailable response for inbound webhooks during shutdown
 * so GitHub / webhook senders retry delivery against a healthy replica.
 */
export function webhookShuttingDownResponse(): NextResponse {
  return NextResponse.json(
    {
      error: "Server is shutting down and temporarily unable to accept new webhooks.",
      code: "SERVICE_UNAVAILABLE_SHUTTING_DOWN",
    },
    {
      status: 503,
      headers: {
        "Retry-After": DEFAULT_WEBHOOK_RETRY_AFTER_SECONDS,
        "Cache-Control": "no-store, no-cache, must-revalidate",
      },
    },
  );
}

/**
 * Handle server SIGTERM/SIGINT graceful shutdown (#2547):
 * 1. Immediately reject new webhooks with 503 (`isServerShuttingDown() === true`).
 * 2. Wait up to the configurable grace period for running scans to complete.
 * 3. If scans remain unfinished after timeout, mark their Check Runs as `failure`
 *    with a clear shutdown explanation and mark unfinished ScanJob rows FAILED.
 * 4. Close HTTP/Redis resources cleanly.
 */
export function handleServerShutdown(
  signal: string,
  options: ServerShutdownOptions = {},
): Promise<ServerShutdownResult> {
  const state = getShutdownState();
  if (state.shutdownPromise) {
    return state.shutdownPromise;
  }

  beginServerShutdown(signal);
  const timeoutMs = resolveServerShutdownTimeoutMs(options.timeoutMs);

  const runShutdown = async (): Promise<ServerShutdownResult> => {
    const initialCount = getInFlightScanCount();
    logger.warn(
      `[ServerShutdown] Received ${signal}. Rejecting new webhooks with 503 and waiting up to ${timeoutMs}ms for ${initialCount} running scan(s) to finish...`,
    );

    if (options.onBeforeDrain) {
      try {
        await options.onBeforeDrain();
      } catch (err) {
        logger.error("[ServerShutdown] Error in onBeforeDrain hook", { error: err });
      }
    }

    const drained = await waitForInFlightScansDrain(timeoutMs);
    const remaining = getInFlightScanCount();
    const timedOut = !drained || remaining > 0;

    if (timedOut && remaining > 0) {
      const failureReason = `SecureFlow server received ${signal} and could not finish the scan within the ${timeoutMs}ms shutdown grace period. Please retry or re-run checks.`;
      logger.error(
        `[ServerShutdown] Grace period (${timeoutMs}ms) expired with ${remaining} unfinished scan(s). Marking Check Runs and ScanJobs as failed...`,
      );
      await handleInterruptedScans(failureReason, {
        markCheckRun: true,
        conclusion: "failure",
        markDbFailed: true,
        requeue: options.requeueUnfinished ?? false,
        db: options.db,
      });
    } else {
      logger.info(
        "[ServerShutdown] All running scans finished cleanly within the shutdown grace period.",
      );
    }

    if (options.closeServer) {
      try {
        await options.closeServer();
      } catch (err) {
        logger.error("[ServerShutdown] Error closing HTTP server", { error: err });
      }
    }

    try {
      await closeQueueRedis();
    } catch (err) {
      logger.error("[ServerShutdown] Error closing queue Redis", { error: err });
    }

    const result: ServerShutdownResult = {
      signal,
      timedOut,
      timeoutMs,
      remainingScansAtTimeout: remaining,
    };

    if (options.onShutdownComplete) {
      await options.onShutdownComplete(result);
    }

    return result;
  };

  state.shutdownPromise = runShutdown();
  return state.shutdownPromise;
}

/**
 * Register process SIGTERM and SIGINT handlers once for Next.js server / entrypoint.
 * Returns a cleanup callback to detach the listeners (for tests).
 */
export function setupServerSignalHandlers(options: ServerShutdownOptions = {}): () => void {
  const state = getShutdownState();
  if (state.signalHandlersRegistered && !options.forceRegister) {
    return () => {};
  }
  state.signalHandlersRegistered = true;

  const onSigTerm = () => {
    void handleServerShutdown("SIGTERM", options).then(() => {
      if (process.env.NODE_ENV !== "test" && options.exitOnComplete !== false) {
        process.exit(0);
      }
    });
  };

  const onSigInt = () => {
    void handleServerShutdown("SIGINT", options).then(() => {
      if (process.env.NODE_ENV !== "test" && options.exitOnComplete !== false) {
        process.exit(0);
      }
    });
  };

  process.once("SIGTERM", onSigTerm);
  process.once("SIGINT", onSigInt);

  return () => {
    process.removeListener("SIGTERM", onSigTerm);
    process.removeListener("SIGINT", onSigInt);
    state.signalHandlersRegistered = false;
  };
}

/**
 * Returns live readiness state (`READY` 200 vs `DRAINING` 503 with remaining
 * shutdown grace seconds) for load-balancer health probes.
 */
export function getDrainReadinessStatus(nowMs = Date.now()): DrainReadinessStatus {
  const state = getShutdownState();
  return evaluateDrainReadiness({
    shuttingDown: isServerShuttingDown(),
    startedAtMs: state.startedAt,
    timeoutMs: resolveServerShutdownTimeoutMs(),
    nowMs,
  });
}

export async function executeOrderedShutdownSequence(
  hooks: readonly ShutdownHook[],
  hardTimeoutMs = DEFAULT_SERVER_SHUTDOWN_TIMEOUT_MS,
): Promise<OrderedShutdownReport> {
  const coordinator = new OrderedShutdownCoordinator();
  for (const h of hooks) {
    coordinator.registerHook(h);
  }
  return coordinator.initiateShutdown(hardTimeoutMs);
}
