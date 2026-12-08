import { releaseLock } from "./lock";
import { postScanCancelledCheckRun, postScanErrorCheckRun } from "../scanner/check-run";
import { getGitHubAppCredentials } from "@/lib/github/app-auth";
import { App } from "octokit";
import prisma from "@/lib/prisma";
import { logger } from "@/lib/logger";

export interface ActiveScan {
  /** Set before transferring the job so the old processor cannot publish. */
  interrupted?: boolean;
  id: string;
  scanJobId?: string;
  job?: any;
  repositoryFullName: string;
  owner: string;
  repo: string;
  prNumber: number;
  headSha?: string;
  installationId?: number | string;
  checkRunId?: number;
  lockKey?: string;
  lockToken?: string;
  lockHeartbeat?: { stop: () => void };
  cancelCheckRun?: (reason?: string) => Promise<void>;
  failCheckRun?: (reason: string) => Promise<void>;
  requeueJob?: () => Promise<void>;
}

const activeScans = new Map<string, ActiveScan>();
const drainWaiters = new Set<() => void>();
let interruptionInProgress: Promise<void> | null = null;

export class ScanInterruptedError extends Error {
  constructor() {
    super("Scan interrupted for worker shutdown recovery");
    this.name = "ScanInterruptedError";
  }
}

/** Transfer the actual active job instead of adding a duplicate of its ID. */
export async function recoverActiveScanJob(job: {
  token?: string;
  getState: () => Promise<string>;
  moveToDelayed: (timestamp: number, token?: string) => Promise<void>;
}): Promise<void> {
  const state = await job.getState();
  if (["waiting", "delayed", "completed"].includes(state)) return;
  if (state !== "active" || !job.token)
    throw new Error(`Cannot recover scan job in state ${state}`);
  await job.moveToDelayed(Date.now(), job.token);
}

/**
 * Register an in-flight scan for graceful shutdown tracking.
 */
export function registerInFlightScan(scan: ActiveScan): void {
  activeScans.set(scan.id, scan);
}

function notifyDrainWaitersIfIdle(): void {
  if (activeScans.size === 0 && drainWaiters.size > 0) {
    for (const resolve of drainWaiters) {
      resolve();
    }
    drainWaiters.clear();
  }
}

/**
 * Unregister a completed or failed scan.
 */
export function unregisterInFlightScan(id: string): void {
  activeScans.delete(id);
  notifyDrainWaitersIfIdle();
}

/**
 * Wait until all active in-flight scans finish or `timeoutMs` elapses.
 * Returns `true` if all scans drained cleanly, `false` on timeout.
 */
export async function waitForInFlightScansDrain(timeoutMs: number): Promise<boolean> {
  if (activeScans.size === 0) return true;
  if (timeoutMs <= 0) return false;

  return new Promise<boolean>((resolve) => {
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      drainWaiters.delete(onDrained);
      resolve(activeScans.size === 0);
    }, timeoutMs);

    const onDrained = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      drainWaiters.delete(onDrained);
      resolve(true);
    };

    drainWaiters.add(onDrained);
  });
}

/**
 * Return all currently active in-flight scans.
 */
export function getInFlightScans(): ActiveScan[] {
  return Array.from(activeScans.values());
}

/**
 * Return the number of currently active in-flight scans.
 */
export function getInFlightScanCount(): number {
  return activeScans.size;
}

/**
 * Clear the in-flight scans registry (used primarily in tests).
 */
export function clearInFlightScans(): void {
  activeScans.clear();
  notifyDrainWaitersIfIdle();
}

export interface HandleInterruptedScansOptions {
  markCheckRun?: boolean;
  requeue?: boolean;
  conclusion?: "neutral" | "cancelled" | "failure";
  markDbFailed?: boolean;
  db?: {
    scanJob?: {
      updateMany?: (args: any) => Promise<unknown>;
    };
  };
}

/**
 * Clean up scans that could not complete within the graceful shutdown grace period (#1894).
 *
 * For each in-flight scan:
 * 1. Stops the lock heartbeat and releases the per-PR lock so subsequent workers can run.
 * 2. Marks the GitHub Check Run as neutral/cancelled with a clear explanatory notice,
 *    ensuring PRs are never left in an indefinite "in progress" state.
 * 3. Re-queues the job with queue-level deduplication so another worker can complete the scan.
 */
export async function handleInterruptedScans(
  reason?: string,
  options: HandleInterruptedScansOptions = {},
): Promise<void> {
  if (interruptionInProgress) return interruptionInProgress;
  interruptionInProgress = recoverInterruptedScans(reason, options);
  try {
    await interruptionInProgress;
  } finally {
    interruptionInProgress = null;
  }
}

async function recoverInterruptedScans(
  reason: string = "Worker container was stopped or rescheduled before the scan could complete. The scan has been re-queued.",
  options: HandleInterruptedScansOptions = {},
): Promise<void> {
  const scans = getInFlightScans();
  if (scans.length === 0) return;

  logger.info(`[Shutdown] Handling ${scans.length} interrupted in-flight scan(s)...`);

  for (const scan of scans) {
    const scanLog = logger.child({
      scanJobId: scan.scanJobId,
      repository: scan.repositoryFullName,
      prNumber: scan.prNumber,
    });
    scan.interrupted = true;
    let recovered = options.requeue === false;
    try {
      // 1. Stop heartbeat so lock renewal ceases immediately
      if (scan.lockHeartbeat && typeof scan.lockHeartbeat.stop === "function") {
        scan.lockHeartbeat.stop();
      }

      // 2. Release distributed lock so another worker or retry can acquire it immediately
      if (scan.lockKey && scan.lockToken) {
        try {
          await releaseLock(scan.lockKey, scan.lockToken);
          scanLog.info(`[Shutdown] Released lock ${scan.lockKey} for PR #${scan.prNumber}`);
        } catch (lockErr) {
          scanLog.error(`[Shutdown] Failed to release lock ${scan.lockKey}`, { error: lockErr });
        }
      }

      // 3. Mark check run as failed/neutral/cancelled (never left "in progress")
      const conclusion = options.conclusion ?? "neutral";
      if (options.markCheckRun !== false) {
        try {
          if (conclusion === "failure") {
            if (scan.failCheckRun) {
              await scan.failCheckRun(reason);
            } else if (scan.cancelCheckRun) {
              await scan.cancelCheckRun(reason);
            } else if (scan.installationId && scan.owner && scan.repo && scan.headSha) {
              const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
              const appClient = new App({
                appId,
                privateKey,
                ...(customOctokit ? { Octokit: customOctokit } : {}),
              });
              const octokit = await appClient.getInstallationOctokit(Number(scan.installationId));
              await postScanErrorCheckRun(octokit as any, {
                owner: scan.owner,
                repo: scan.repo,
                headSha: scan.headSha,
                checkRunId: scan.checkRunId,
                reason,
              });
            }
          } else if (scan.cancelCheckRun) {
            await scan.cancelCheckRun(reason);
          } else if (scan.installationId && scan.owner && scan.repo && scan.headSha) {
            const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
            const appClient = new App({
              appId,
              privateKey,
              ...(customOctokit ? { Octokit: customOctokit } : {}),
            });
            const octokit = await appClient.getInstallationOctokit(Number(scan.installationId));
            await postScanCancelledCheckRun(octokit as any, {
              owner: scan.owner,
              repo: scan.repo,
              headSha: scan.headSha,
              checkRunId: scan.checkRunId,
              reason,
              conclusion,
            });
          }
          scanLog.info(
            `[Shutdown] Marked check run as ${conclusion} for ${scan.repositoryFullName}#${scan.prNumber}`,
          );
        } catch (checkErr) {
          scanLog.error(
            `[Shutdown] Failed to mark check run for ${scan.repositoryFullName}#${scan.prNumber}`,
            { error: checkErr },
          );
        }
      }

      // 3b. Mark unfinished ScanJob rows FAILED when requested so DB never stays RUNNING (#2547)
      if (options.markDbFailed && scan.scanJobId) {
        const dbClient = options.db ?? (prisma as any);
        if (typeof dbClient?.scanJob?.updateMany === "function") {
          try {
            await dbClient.scanJob.updateMany({
              where: {
                id: scan.scanJobId,
                status: { in: ["PENDING", "RUNNING"] },
              },
              data: {
                status: "FAILED",
                error: reason,
                completedAt: new Date(),
              },
            });
          } catch (dbErr) {
            scanLog.error(`[Shutdown] Failed to mark ScanJob ${scan.scanJobId} as FAILED`, {
              error: dbErr,
            });
          }
        }
      }

      // 4. Re-queue the job with existing deduplication so another worker completes the scan
      if (options.requeue !== false) {
        try {
          if (scan.requeueJob) {
            await scan.requeueJob();
          } else if (scan.job) await recoverActiveScanJob(scan.job);
          else throw new Error("Interrupted scan has no recoverable queue job");
          recovered = true;
          scanLog.info(
            `[Shutdown] Re-queued scan job for ${scan.repositoryFullName}#${scan.prNumber}`,
          );
        } catch (requeueErr) {
          scanLog.error(
            `[Shutdown] Failed to re-queue job for ${scan.repositoryFullName}#${scan.prNumber}`,
            { error: requeueErr },
          );
        }
      }
    } finally {
      if (recovered) {
        activeScans.delete(scan.id);
        notifyDrainWaitersIfIdle();
      }
    }
  }
}
