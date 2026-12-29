import { NextRequest, NextResponse } from "next/server";
import * as nextServer from "next/server";
import { addWebhookJob } from "@/lib/queue/webhookQueue";
import { enqueueWebhookScanJob } from "@/lib/queue/webhook-scan-job";
import { logger } from "@/lib/logger";

export const maxDuration = 60; // optionally increase timeout if not already set

import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { readBoundedRequestBytes } from "@/lib/request-body";
import {
  isPayloadTooLarge,
  isTrackedEvent,
  isSecureFlowCheckRun,
  isSecureFlowCheckSuite,
  normalizeDeliveryId,
  parseGithubSignature,
  parseMaxWebhookBytes,
  parseWebhookPayload,
  verifyWebhookSignatureWithRotation,
  resolveWebhookSecretCandidates,
  webhookJobId,
} from "@/lib/github/webhook-verification";
import { claimPersistentWebhookDelivery, releaseWebhookDelivery } from "@/lib/github/webhook-dedup";
import { env } from "@/lib/env";
import prisma from "@/lib/prisma";
import { withSpan, injectTraceContext, getActiveTraceContext } from "@/lib/tracing";
import { recordWebhookDelivery, WEBHOOK_REASON_CODES } from "@/lib/webhooks/delivery-recorder";
import { recordWebhookSignatureRejection } from "@/lib/security/webhook-rejection-events";
import { recordLatestPullRequestHead } from "@/lib/scanner/pull-request-head";
import {
  clearArchivedPullRequest,
  markPullRequestArchived,
} from "@/lib/github/pull-request-archive";
import { isMergedPayload } from "@/lib/github/pull-request-facts";
import { verifyGithubWebhookSourceIp } from "@/lib/github/webhook-ip-allowlist";
import { UNKNOWN_CLIENT_IP } from "@/lib/client-ip";
import { isServerShuttingDown, webhookShuttingDownResponse } from "@/lib/server/shutdown";
import { ensureWebhookQueuedCheckRun } from "@/lib/github/queued-check-run";
import {
  checkPrRescanRateLimit,
  extractCheckRerunTarget,
  parseIssueCommentRescanPayload,
} from "@/lib/github/rescan-command";
import { parseIssueCommentExplainPayload } from "@/lib/github/explain-command";
import { parseCheckRunRequestedActionPayload } from "@/lib/github/check-run-actions";

/**
 * GitHub webhook ingest (#562, #1534).
 *
 * The admission order is deliberate and is the substance of this change:
 *
 *   size → delivery id → signature → deduplication → parse → dispatch on event
 *
 * The route previously dispatched on `x-github-event` *first* and verified the
 * signature second, so an unauthenticated caller sending `x-github-event: push`
 * received `200 {"message":"Event not tracked"}`. Beyond being a free
 * unauthenticated 200 and an oracle for "endpoint exists" vs "signature
 * rejected", it meant `ping` — GitHub's very first delivery when a webhook is
 * registered — was answered without the secret ever being exercised, so a
 * webhook configured with the wrong secret looked healthy in the GitHub UI.
 *
 * Deduplication runs immediately after signature verification so unauthenticated
 * or forged deliveries cannot poison Redis keys, while redelivered webhooks return
 * 200 without enqueuing scans or posting duplicate comments (#1534).
 *
 * The verification primitives live in `src/lib/github/webhook-verification.ts`
 * and `src/lib/github/webhook-dedup.ts` so each branch is unit-testable without
 * constructing a request.
 */

// Runs in the webhook worker now (see `src/lib/queue/worker.ts`); re-exported
// so existing callers and tests keep importing it from here.
export { handlePullRequestSynchronize } from "@/lib/sbom/pull-request-manifests";
export {
  validateWebhookSignature,
  verifySignature,
  verifyWebhookSignatureWithRotation,
  resolveWebhookSecrets,
  isSecureFlowCheckRun,
  isSecureFlowCheckSuite,
} from "@/lib/github/webhook-verification";
export { isDuplicateDelivery, recordWebhookDelivery } from "@/lib/github/webhook-dedup";
export {
  computeRequestFingerprint,
  IdempotencyRequestGuard,
} from "@/lib/idempotency/request-guard";

/**
 * Triggers security tracking or alert logging loops when repository protection controls change
 */
export async function handleBranchProtectionMutation(
  payload: Record<string, unknown> | any,
  correlationId?: string,
) {
  const action = payload.action; // 'created', 'edited', or 'deleted'
  const ruleName = payload.rule?.name;
  const repoName = payload.repository?.full_name;
  const log = correlationId ? logger.child({ correlationId }) : logger;

  const msg = `[SECURITY_GOVERNANCE] Branch protection rule '${ruleName}' was ${action} on repo ${repoName}.`;
  log.warn(msg, { ruleName, action, repoName, correlationId });
  // Hook up secondary administrative logging mechanisms or compliance monitoring flags here
}

const handler = withErrorHandler(async function POST(req: NextRequest) {
  if (isServerShuttingDown()) {
    return webhookShuttingDownResponse();
  }

  // 1. Resolve delivery and correlation IDs first (#1537)
  const rawDeliveryId = req.headers.get("x-github-delivery");
  const deliveryId = normalizeDeliveryId(rawDeliveryId);
  const correlationId = deliveryId ?? crypto.randomUUID();
  const eventHeader = req.headers.get("x-github-event") || "unknown";
  const log = logger.child({ correlationId, deliveryId: deliveryId ?? undefined });

  return withSpan("webhook.delivery", async (span) => {
    span.setAttribute("secureflow.correlation_id", correlationId);
    span.setAttribute("secureflow.event", eventHeader);
    if (deliveryId) span.setAttribute("secureflow.delivery_id", deliveryId);

    // 1.5 Opt-in GitHub source IP allowlist before reading body or checking secrets (#2136).
    const ipCheck = await verifyGithubWebhookSourceIp(req);
    if (!ipCheck.allowed) {
      const errorDetail =
        ipCheck.clientIp === UNKNOWN_CLIENT_IP || !ipCheck.clientIp
          ? "Client IP could not be verified against trusted proxy configuration"
          : `Source IP ${ipCheck.clientIp} is not in the GitHub webhook IP allowlist`;
      log.warn(`[SECURITY_WARNING] GitHub webhook rejected by IP allowlist: ${errorDetail}`, {
        reasonCode: WEBHOOK_REASON_CODES.IP_NOT_ALLOWED,
        clientIp: ipCheck.clientIp,
        checkReason: ipCheck.reason,
        allowlistSource: ipCheck.source,
      });
      await recordWebhookDelivery({
        deliveryId: deliveryId || "unknown",
        eventType: eventHeader,
        outcome: "rejected",
        reasonCode: WEBHOOK_REASON_CODES.IP_NOT_ALLOWED,
        error: errorDetail,
      });
      throw new AppError("Webhook request rejected: source IP is not allowed", 403);
    }

    // 2. Validate environment configuration
    const secret = process.env.GITHUB_WEBHOOK_SECRET?.trim();
    if (!secret) {
      log.error("Server misconfiguration: GitHub webhook secret is missing.");
      throw new AppError("Server misconfiguration: GitHub webhook secret is missing.", 500);
    }

    const maxBytes = parseMaxWebhookBytes(env.GITHUB_WEBHOOK_MAX_BYTES);

    // 3. Size, from the header, before reading a single byte.
    //
    // `req.text()` buffers the whole body into memory. With a 50/minute rate limit
    // and no cap, one source could make the process buffer ~1.25 GB per minute of
    // unverified bytes — and since verification came after the read, without ever
    // holding a valid signature.
    if (isPayloadTooLarge(req.headers.get("content-length"), maxBytes)) {
      log.warn("Webhook payload exceeds the configured size limit");
      await recordWebhookDelivery({
        deliveryId: deliveryId || "unknown",
        eventType: eventHeader,
        outcome: "rejected",
        reasonCode: WEBHOOK_REASON_CODES.PAYLOAD_TOO_LARGE,
        error: "Webhook payload exceeds the configured size limit",
      });
      throw new AppError("Webhook payload exceeds the configured size limit", 413);
    }
    const webhookSecret = env.GITHUB_WEBHOOK_SECRET ?? process.env.GITHUB_WEBHOOK_SECRET;
    if (!webhookSecret || !webhookSecret.trim()) {
      log.error("GITHUB_WEBHOOK_SECRET is not set");
      await recordWebhookDelivery({
        deliveryId: deliveryId || "unknown",
        eventType: eventHeader,
        outcome: "rejected",
        reasonCode: WEBHOOK_REASON_CODES.INTERNAL_ERROR,
        error: "GITHUB_WEBHOOK_SECRET is not set",
      });
      throw new AppError("GITHUB_WEBHOOK_SECRET is not set", 500);
    }

    // 4. Delivery ID, required.
    //
    // The worker guards its idempotency check on this value being truthy, so a
    // delivery without the header used to skip the duplicate check entirely — and
    // with `attempts: 3` on the queue, a job failing after the scan but before the
    // completion record was fully re-processed on every retry.
    if (!deliveryId) {
      log.warn("Missing or invalid x-github-delivery header");
      await recordWebhookDelivery({
        deliveryId: rawDeliveryId || "missing",
        eventType: eventHeader,
        outcome: "rejected",
        reasonCode: WEBHOOK_REASON_CODES.MISSING_DELIVERY_ID,
        error: "Missing or invalid x-github-delivery header",
      });
      throw new AppError("Missing or invalid x-github-delivery header", 400);
    }

    const signatureHex = parseGithubSignature(
      req.headers.get("x-hub-signature-256") ?? req.headers.get("X-Hub-Signature-256"),
    );
    if (!signatureHex) {
      const msg = `[SECURITY_WARNING] GitHub webhook rejected: Missing or invalid x-hub-signature-256 header (delivery: ${deliveryId})`;
      log.warn(msg);
      await Promise.all([
        recordWebhookDelivery({
          deliveryId,
          eventType: eventHeader,
          outcome: "rejected",
          reasonCode: WEBHOOK_REASON_CODES.MISSING_SIGNATURE,
          error: "Missing or invalid x-hub-signature-256 header",
        }),
        recordWebhookSignatureRejection({
          req,
          deliveryId,
          eventType: eventHeader,
          reason: WEBHOOK_REASON_CODES.MISSING_SIGNATURE,
        }),
      ]);
      throw new AppError("Missing or invalid x-hub-signature-256 header", 401);
    }

    // Read bounded raw bytes (streaming abort if > maxBytes) so the HMAC signature is
    // checked over the exact bytes received before anything parses them.
    let rawPayloadBytes: Uint8Array;
    try {
      rawPayloadBytes = await readBoundedRequestBytes(req, maxBytes);
    } catch (error) {
      if (error instanceof AppError && error.statusCode === 413) {
        log.warn("Webhook payload exceeds the configured size limit");
        await recordWebhookDelivery({
          deliveryId,
          eventType: eventHeader,
          outcome: "rejected",
          reasonCode: WEBHOOK_REASON_CODES.PAYLOAD_TOO_LARGE,
          error: "Webhook payload exceeds the configured size limit",
        });
        throw new AppError("Webhook payload exceeds the configured size limit", 413);
      }
      throw error;
    }

    // 5. Signature, before the body is interpreted in any way.
    // Supports zero-downtime secret rotation without extra env vars: evaluates the active
    // secret and any fallback secrets from Redis grace period or comma/newline-separated
    // GITHUB_WEBHOOK_SECRET / GITHUB_WEBHOOK_SECRET_FILE entries.
    const { current: currentSecret, previousSecrets } =
      await resolveWebhookSecretCandidates(secret);

    const matchedSecret = verifyWebhookSignatureWithRotation(
      rawPayloadBytes,
      currentSecret,
      previousSecrets,
      signatureHex,
    );

    if (!matchedSecret) {
      const msg = `[SECURITY_WARNING] GitHub webhook rejected: Invalid signature for delivery ${deliveryId}`;
      log.warn(msg);
      await Promise.all([
        recordWebhookDelivery({
          deliveryId,
          eventType: eventHeader,
          outcome: "rejected",
          reasonCode: WEBHOOK_REASON_CODES.BAD_SIGNATURE,
          error: "Invalid GitHub webhook signature",
        }),
        recordWebhookSignatureRejection({
          req,
          deliveryId,
          eventType: eventHeader,
          reason: WEBHOOK_REASON_CODES.BAD_SIGNATURE,
        }),
      ]);
      throw new AppError("Invalid GitHub webhook signature", 401);
    }

    const rawPayloadText = new TextDecoder("utf-8").decode(rawPayloadBytes);

    if (matchedSecret === "previous") {
      log.warn("GitHub webhook signature verified using previous secret", {
        deliveryId,
        matchedSecret,
      });
    } else {
      log.info("GitHub webhook signature verified using current secret", {
        deliveryId,
        matchedSecret,
      });
    }

    // 5. Deduplication: GitHub retries webhook deliveries and users can redeliver
    // them from app settings. Deduplicate using an atomic set-if-absent in Redis
    // with a 24-hour TTL after signature verification so unauthenticated requests
    // cannot poison keys. Repeat deliveries return 200 without enqueuing a scan (#1534).
    const dedup = await claimPersistentWebhookDelivery(deliveryId, { db: prisma as any });
    if (dedup.isDuplicate) {
      log.warn(`[WEBHOOK_DEDUPE] Duplicate GitHub webhook delivery ignored: ${deliveryId}`);
      await recordWebhookDelivery({
        deliveryId,
        eventType: eventHeader,
        outcome: "ignored",
        reasonCode: WEBHOOK_REASON_CODES.DUPLICATE,
        error: "Duplicate webhook delivery ignored",
      });
      return NextResponse.json(
        { status: "duplicate", message: "Duplicate webhook delivery ignored", deliveryId },
        { status: 200 },
      );
    }

    // 6. Parse.
    //
    // This was a bare `JSON.parse` inline. A verified-but-malformed body threw a
    // SyntaxError with no `statusCode`, so the error handler fell through to 500 —
    // which GitHub treats as retryable, re-delivering a payload that can never
    // succeed.
    const parsed = parseWebhookPayload(rawPayloadText);
    if (!parsed.ok) {
      log.warn(`Webhook payload parse failed: ${parsed.reason}`);
      await recordWebhookDelivery({
        deliveryId,
        eventType: eventHeader,
        outcome: "rejected",
        reasonCode: WEBHOOK_REASON_CODES.INVALID_PAYLOAD,
        error: parsed.reason,
      });
      throw new AppError(parsed.reason, 400);
    }

    const event = req.headers.get("x-github-event");
    const parsedInstallationId =
      (parsed.payload as any)?.installation?.id != null
        ? String((parsed.payload as any).installation.id)
        : null;

    // 7. Dispatch — now that the delivery is known to be genuine and new.
    if (event === "ping") {
      // Answered only after verification, so a successful ping is real evidence
      // that the configured secret matches ours.
      log.info("Received ping event; signature verified");
      await recordWebhookDelivery({
        deliveryId,
        eventType: "ping",
        repository: (parsed.payload as any)?.repository?.full_name ?? null,
        installationId: parsedInstallationId,
        outcome: "ignored",
        reasonCode: WEBHOOK_REASON_CODES.PING,
      });
      return NextResponse.json(
        { status: "pong", deliveryId, correlationId, message: "Webhook signature verified" },
        { status: 200 },
      );
    }

    if (!isTrackedEvent(event)) {
      log.info(`Event not tracked: ${event}`);
      await recordWebhookDelivery({
        deliveryId,
        eventType: event || "unknown",
        repository: (parsed.payload as any)?.repository?.full_name ?? null,
        outcome: "ignored",
        reasonCode: WEBHOOK_REASON_CODES.UNTRACKED_EVENT,
        error: `Event not tracked: ${event}`,
      });
      return NextResponse.json(
        { message: "Event not tracked", deliveryId, correlationId },
        { status: 200 },
      );
    }

    if (event === "push") {
      const pushPayload = parsed.payload as Record<string, unknown>;
      const pushRepo = pushPayload.repository as
        { full_name?: string; default_branch?: string } | undefined;
      const isDeleted =
        pushPayload.deleted === true ||
        pushPayload.after === "0000000000000000000000000000000000000000";
      if (isDeleted) {
        log.info("Push branch deletion event ignored");
        await recordWebhookDelivery({
          deliveryId,
          eventType: "push",
          repository: pushRepo?.full_name ?? null,
          outcome: "ignored",
          reasonCode: WEBHOOK_REASON_CODES.BRANCH_DELETED,
        });
        return NextResponse.json(
          { message: "Branch deletion push ignored", deliveryId, correlationId },
          { status: 200 },
        );
      }

      const pushRef = typeof pushPayload.ref === "string" ? pushPayload.ref : null;
      const defaultBranch =
        typeof pushRepo?.default_branch === "string" && pushRepo.default_branch.trim()
          ? pushRepo.default_branch.trim()
          : null;

      if (pushRef && !pushRef.startsWith("refs/heads/")) {
        log.info(`Non-branch push ref ignored: ${pushRef}`);
        await recordWebhookDelivery({
          deliveryId,
          eventType: "push",
          repository: pushRepo?.full_name ?? null,
          outcome: "ignored",
          reasonCode: WEBHOOK_REASON_CODES.NON_DEFAULT_BRANCH,
        });
        return NextResponse.json(
          { message: "Non-branch push ignored", deliveryId, correlationId },
          { status: 200 },
        );
      }

      if (pushRef && defaultBranch && pushRef !== `refs/heads/${defaultBranch}`) {
        log.info(`Push to non-default branch ignored: ${pushRef} (default: ${defaultBranch})`);
        await recordWebhookDelivery({
          deliveryId,
          eventType: "push",
          repository: pushRepo?.full_name ?? null,
          outcome: "ignored",
          reasonCode: WEBHOOK_REASON_CODES.NON_DEFAULT_BRANCH,
        });
        return NextResponse.json(
          { message: "Push to non-default branch ignored", deliveryId, correlationId },
          { status: 200 },
        );
      }
    }

    if (event === "merge_group" && parsed.payload.action !== "checks_requested") {
      log.info(`Action not tracked for merge_group: ${parsed.payload.action}`);
      await recordWebhookDelivery({
        deliveryId,
        eventType: "merge_group",
        action: typeof parsed.payload.action === "string" ? parsed.payload.action : null,
        repository: (parsed.payload as any)?.repository?.full_name ?? null,
        outcome: "ignored",
        reasonCode: WEBHOOK_REASON_CODES.UNTRACKED_ACTION,
      });
      return NextResponse.json(
        { message: "Action not tracked", deliveryId, correlationId },
        { status: 200 },
      );
    }

    // Pre-filter check_run and check_suite events: support rerequested (both) and requested_action (check_run) (#1863, #2726, #3273)
    if (event === "check_run" || event === "check_suite") {
      const isRequestedAction =
        event === "check_run" && parsed.payload.action === "requested_action";
      if (parsed.payload.action !== "rerequested" && !isRequestedAction) {
        log.info(`${event} action not tracked: ${parsed.payload.action}`);
        await recordWebhookDelivery({
          deliveryId,
          eventType: event,
          action: typeof parsed.payload.action === "string" ? parsed.payload.action : null,
          repository: (parsed.payload as any)?.repository?.full_name ?? null,
          outcome: "ignored",
          reasonCode: WEBHOOK_REASON_CODES.UNTRACKED_ACTION,
        });
        return NextResponse.json(
          { message: "Action not tracked", deliveryId, correlationId },
          { status: 200 },
        );
      }

      const configuredAppId = env.GITHUB_APP_ID ?? process.env.GITHUB_APP_ID;
      const isOwnedBySecureFlow =
        event === "check_run"
          ? isSecureFlowCheckRun(parsed.payload.check_run, configuredAppId)
          : isSecureFlowCheckSuite(parsed.payload.check_suite, configuredAppId);

      if (!isOwnedBySecureFlow) {
        const ignoreMessage =
          event === "check_run"
            ? "Check run not created by SecureFlow ignored"
            : "Check suite not created by SecureFlow ignored";
        log.info(ignoreMessage);
        await recordWebhookDelivery({
          deliveryId,
          eventType: event,
          action: typeof parsed.payload.action === "string" ? parsed.payload.action : null,
          repository: (parsed.payload as any)?.repository?.full_name ?? null,
          outcome: "ignored",
          reasonCode: WEBHOOK_REASON_CODES.FOREIGN_CHECK,
          error: ignoreMessage,
        });
        return NextResponse.json(
          { message: ignoreMessage, deliveryId, correlationId },
          { status: 200 },
        );
      }

      if (isRequestedAction) {
        const parsedCheckAction = parseCheckRunRequestedActionPayload(parsed.payload);
        if (!parsedCheckAction) {
          log.info("check_run requested_action ignored (unsupported action identifier or context)");
          await recordWebhookDelivery({
            deliveryId,
            eventType: event,
            action: "requested_action",
            repository: (parsed.payload as any)?.repository?.full_name ?? null,
            outcome: "ignored",
            reasonCode: WEBHOOK_REASON_CODES.UNTRACKED_ACTION,
          });
          return NextResponse.json(
            { message: "Check run requested action not tracked", deliveryId, correlationId },
            { status: 200 },
          );
        }
        if (parsedCheckAction.prNumber) {
          span.setAttribute("secureflow.pr_number", parsedCheckAction.prNumber);
        }
        span.setAttribute("secureflow.requested_action", parsedCheckAction.actionIdentifier);
      } else {
        const rerunTarget = extractCheckRerunTarget(event, parsed.payload);
        if (rerunTarget.prNumber) {
          span.setAttribute("secureflow.pr_number", rerunTarget.prNumber);
        }
        if (rerunTarget.repositoryFullName && rerunTarget.prNumber) {
          const rateDecision = await checkPrRescanRateLimit(
            rerunTarget.repositoryFullName,
            rerunTarget.prNumber,
          );
          if (!rateDecision.allowed) {
            const retryAfterSeconds = Math.max(
              1,
              Math.ceil((rateDecision.resetAt - Date.now()) / 1000),
            );
            const rateMsg = `Per-PR rescan rate limit exceeded for ${rerunTarget.repositoryFullName}#${rerunTarget.prNumber}`;
            log.warn(`[Webhook] ${rateMsg}`, {
              event,
              deliveryId,
              limit: rateDecision.limit,
              retryAfterSeconds,
            });
            await recordWebhookDelivery({
              deliveryId,
              eventType: event,
              action: "rerequested",
              repository: rerunTarget.repositoryFullName,
              installationId: (parsed.payload as any)?.installation?.id ?? null,
              outcome: "rejected",
              reasonCode: WEBHOOK_REASON_CODES.RATE_LIMITED,
              error: rateMsg,
            });
            return NextResponse.json(
              {
                error: rateMsg,
                reasonCode: WEBHOOK_REASON_CODES.RATE_LIMITED,
                retryAfterSeconds,
                deliveryId,
                correlationId,
              },
              {
                status: 429,
                headers: {
                  "Retry-After": String(retryAfterSeconds),
                },
              },
            );
          }
        }
      }
    }

    if (event === "issue_comment") {
      const rescanCommand = parseIssueCommentRescanPayload(parsed.payload);
      const explainCommand = rescanCommand ? null : parseIssueCommentExplainPayload(parsed.payload);
      if (!rescanCommand && !explainCommand) {
        log.info("issue_comment ignored (not a PR /secureflow rescan or explain command)");
        await recordWebhookDelivery({
          deliveryId,
          eventType: "issue_comment",
          action: typeof parsed.payload.action === "string" ? parsed.payload.action : null,
          repository: (parsed.payload as any)?.repository?.full_name ?? null,
          outcome: "ignored",
          reasonCode: WEBHOOK_REASON_CODES.UNTRACKED_ACTION,
        });
        return NextResponse.json(
          { message: "Comment does not trigger SecureFlow rescan", deliveryId, correlationId },
          { status: 200 },
        );
      }
      const commandPrNumber = rescanCommand?.prNumber ?? explainCommand?.prNumber;
      if (commandPrNumber) {
        span.setAttribute("secureflow.pr_number", commandPrNumber);
      }
    }

    // 8. Delegate to the queue.
    //
    // The job ID is derived from the delivery ID so BullMQ collapses a replayed
    // delivery before a worker picks it up, rather than leaving the worker's
    // database check as the only defence.
    //
    // All Zod validation, Prisma idempotency checks and DB relations live in the
    // worker that processes this job.
    //
    // `replaceFailed`: a delivery whose job exhausted its attempts keeps its job ID
    // in the queue, so without this a redelivery of that same delivery (GitHub's
    // "Redeliver" button reuses the delivery ID) is deduped against the dead job,
    // answered 202, and never runs. Only a *failed* job is replaced; a waiting,
    // active or completed one still collapses the replay. The request is already
    // signature-verified, so only GitHub can cause this.
    log.info(`Enqueuing webhook job for event: ${event}`);
    if (parsed.payload) {
      const repo = (parsed.payload as any)?.repository;
      const pr = (parsed.payload as any)?.pull_request;
      const action = (parsed.payload as any)?.action;
      if (repo?.full_name || repo?.id) {
        span.setAttribute("secureflow.repository_id", repo.full_name || String(repo.id));
      }
      if (pr?.number) {
        span.setAttribute("secureflow.pr_number", pr.number);
      }
      if (action) {
        span.setAttribute("secureflow.action", action);
      }
      if (
        event === "pull_request" &&
        repo?.full_name &&
        typeof pr?.number === "number" &&
        typeof pr?.head?.sha === "string" &&
        ["opened", "synchronize", "reopened", "ready_for_review", "converted_to_draft"].includes(
          action,
        )
      ) {
        if (action === "reopened") {
          await clearArchivedPullRequest(repo.full_name, pr.number);
        }
        await recordLatestPullRequestHead(repo.full_name, pr.number, pr.head.sha);
      }
      if (
        event === "pull_request" &&
        action === "closed" &&
        repo?.full_name &&
        typeof pr?.number === "number"
      ) {
        await markPullRequestArchived(
          repo.full_name,
          pr.number,
          isMergedPayload(pr) ? "MERGED" : "CLOSED",
        );
      }
    }

    const traceContext = injectTraceContext({}, span);
    const activeTraceId = getActiveTraceContext().traceId;

    let scanJobId: string | undefined;
    if (typeof (prisma as any)?.scanJob?.create === "function") {
      try {
        const enqueueResult = await enqueueWebhookScanJob({
          deliveryId,
          correlationId,
          event,
          payload: parsed.payload as Record<string, unknown>,
          db: prisma as any,
        });
        scanJobId = enqueueResult.scanJob.id;

        if (enqueueResult.commitDeduplicated) {
          log.info(
            `Deduplicated concurrent webhook delivery ${deliveryId} against ScanJob ${scanJobId}`,
          );
          await recordWebhookDelivery({
            deliveryId,
            eventType: event || "unknown",
            action: (parsed.payload as any)?.action ?? null,
            repository: (parsed.payload as any)?.repository?.full_name ?? null,
            outcome: "queued",
            reasonCode: WEBHOOK_REASON_CODES.QUEUED,
          });
          return NextResponse.json(
            { status: "queued", deliveryId, correlationId, scanJobId, deduplicated: true },
            { status: 202 },
          );
        }
      } catch (scanJobErr: any) {
        log.warn("Failed to persist durable ScanJob row; falling back to queue-only dispatch", {
          error: scanJobErr?.message,
          deliveryId,
        });
      }
    }

    const checkRunId = await withSpan("github.check_run.write", async (checkSpan) => {
      checkSpan.setAttribute("secureflow.correlation_id", correlationId);
      checkSpan.setAttribute("secureflow.event", eventHeader);
      const repoName = (parsed.payload as { repository?: { full_name?: string } })?.repository
        ?.full_name;
      if (repoName) checkSpan.setAttribute("secureflow.repository_id", repoName);
      return await ensureWebhookQueuedCheckRun(event, parsed.payload as Record<string, unknown>, {
        log,
        traceId: activeTraceId,
      });
    });

    const jobData = {
      payload: parsed.payload,
      deliveryId,
      event,
      correlationId,
      ...(scanJobId ? { scanJobId } : {}),
      ...(checkRunId !== undefined ? { checkRunId } : {}),
      traceContext,
    };

    try {
      await addWebhookJob(jobData, { jobId: webhookJobId(deliveryId), replaceFailed: true });
      log.info(`Successfully enqueued webhook job for delivery ${deliveryId}`);
    } catch (error: any) {
      const errMsg = `[DLQ_FALLBACK] BullMQ enqueue failed for delivery ${deliveryId}. Routing to Dead Letter Queue...`;
      log.error(errMsg, { error: error?.message ?? String(error) });

      if (process.env.WEBHOOK_USE_AFTER_HOOK === "true") {
        const nextAfter = (nextServer as { after?: (cb: () => Promise<void> | void) => void })
          .after;
        if (typeof nextAfter === "function") {
          try {
            nextAfter(async () => {
              const { processWebhookJobData } = await import("@/lib/queue/webhook-processor");
              await processWebhookJobData(jobData, webhookJobId(deliveryId));
            });
          } catch (afterErr: any) {
            log.warn("Failed to schedule Next.js after() fallback scan", {
              error: afterErr?.message,
              deliveryId,
            });
          }
        }
      }

      try {
        // Dead-Letter Queue (DLQ) Fallback: Store failed webhook deliveries in the database
        // to ensure no repository scans or push events are skipped during Redis downtime.
        await prisma.webhookDlq.create({
          data: {
            deliveryId,
            event: event || "unknown",
            payload: parsed.payload as any,
            errorMessage: error?.message || "BullMQ enqueue failure",
          },
        });
        const dlqMsg = `[DLQ_FALLBACK] Successfully routed delivery ${deliveryId} to Database DLQ.`;
        log.info(dlqMsg);
      } catch (dbError: any) {
        const dbErrMsg = `[DLQ_FALLBACK] CRITICAL: Failed to save to Database DLQ for delivery ${deliveryId}`;
        log.error(dbErrMsg, { error: dbError?.message ?? String(dbError) });
        await releaseWebhookDelivery(deliveryId, { db: prisma as any });
      }
    }

    await recordWebhookDelivery({
      deliveryId,
      eventType: event || "unknown",
      action: (parsed.payload as any)?.action ?? null,
      repository: (parsed.payload as any)?.repository?.full_name ?? null,
      installationId: parsedInstallationId,
      outcome: "queued",
      reasonCode: WEBHOOK_REASON_CODES.QUEUED,
    });

    return NextResponse.json(
      { status: "queued", deliveryId, correlationId, ...(scanJobId ? { scanJobId } : {}) },
      { status: 202 },
    );
  });
});

// Rate-limit the highest-traffic webhook like the GitLab/Bitbucket routes;
// docs/api.md and openapi.yaml already document 50 requests per 60s and a 429.
export const POST = withRateLimit(handler, {
  limit: 50,
  windowSeconds: 60,
  keyPrefix: "webhook:github",
});
