/**
 * POST /api/webhooks/bitbucket
 *
 * Bitbucket webhook ingestion handler (#1466).
 *
 * Security model:
 * - Validates X-Hub-Signature (sha256=<hex>) using HMAC-SHA256 timing-safe comparison
 * - Size-limited to 1 MiB before full body buffering
 * - Idempotency keyed on X-Request-UUID
 * - Rate limited at 100 req/min per source IP
 *
 * Supports both Bitbucket Cloud and Bitbucket Server (Data Center).
 */

import { NextRequest, NextResponse } from "next/server";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { createLogger } from "@/lib/logger";
import { isServerShuttingDown, webhookShuttingDownResponse } from "@/lib/server/shutdown";
import { readBoundedRequestBytes } from "@/lib/request-body";
import { resolveMaxWebhookBodyBytes } from "@/lib/security/webhookGuard";
import { normalizeBitbucketPrEvent } from "@/lib/webhooks/scm-pr-normalizer";
import {
  dispatchScmPrWebhook,
  resolveScmDeliveryId,
  safeRecordScmDelivery,
} from "@/lib/webhooks/scm-webhook-dispatch";
import { WEBHOOK_REASON_CODES } from "@/lib/webhooks/delivery-recorder";
import {
  parseBitbucketSignature,
  parseBitbucketRequestUuid,
  parseBitbucketEventKey,
  verifyBitbucketSignature,
  isTrackedBitbucketEvent,
  safeBitbucketEventLabel,
  BITBUCKET_SIGNATURE_HEADER,
  BITBUCKET_REQUEST_UUID_HEADER,
  BITBUCKET_EVENT_HEADER,
  BITBUCKET_MAX_PAYLOAD_BYTES,
} from "@/lib/webhooks/bitbucket-verification";

export const dynamic = "force-dynamic";

const logger = createLogger({ context: { component: "webhook-bitbucket" } });

const handler = withErrorHandler(async function POST(req: NextRequest) {
  if (isServerShuttingDown()) {
    return webhookShuttingDownResponse();
  }

  // 1. Validate secret is configured
  const secret = process.env.BITBUCKET_WEBHOOK_SECRET?.trim();
  if (!secret) {
    throw new AppError("Server misconfiguration: BITBUCKET_WEBHOOK_SECRET is not set.", 500);
  }

  const maxBytes = resolveMaxWebhookBodyBytes(
    process.env.WEBHOOK_MAX_BYTES,
    BITBUCKET_MAX_PAYLOAD_BYTES,
  );

  // 2. Reject declared-oversized Content-Length before parsing headers or reading body
  const contentLengthHeader = req.headers.get("content-length");
  if (contentLengthHeader) {
    const contentLength = Number(contentLengthHeader.trim());
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      throw new AppError("Webhook payload exceeds the configured size limit", 413);
    }
  }

  // 3. Parse signature header early — reject immediately if missing
  const signatureHeader = req.headers.get(BITBUCKET_SIGNATURE_HEADER);
  const signatureHex = parseBitbucketSignature(signatureHeader);
  if (!signatureHex) {
    logger.warn("Bitbucket webhook rejected: missing or invalid X-Hub-Signature header");
    throw new AppError("Missing or invalid X-Hub-Signature header", 401);
  }

  // 4. Parse request UUID for idempotency logging
  const requestUuid = parseBitbucketRequestUuid(req.headers.get(BITBUCKET_REQUEST_UUID_HEADER));

  // 5. Read bounded raw bytes (abort stream early with 413 without buffering full body)
  const rawBytes = await readBoundedRequestBytes(req, maxBytes);

  // 6. Verify HMAC signature over raw bytes before decoding or JSON parsing
  if (!verifyBitbucketSignature(signatureHex, secret, rawBytes)) {
    logger.warn("Bitbucket webhook rejected: signature mismatch", {
      uuid: requestUuid ?? "unknown",
    });
    throw new AppError("Invalid webhook signature", 401);
  }

  // 7. Decode and parse JSON payload only after signature verification succeeds
  const body = new TextDecoder("utf-8").decode(rawBytes);
  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(body) as Record<string, unknown>;
  } catch {
    throw new AppError("Webhook payload is not valid JSON", 400);
  }

  // 8. Parse and validate event key
  const eventKeyHeader = req.headers.get(BITBUCKET_EVENT_HEADER);
  const eventKey = parseBitbucketEventKey(eventKeyHeader);
  if (!eventKey) {
    throw new AppError("Missing X-Event-Key header", 400);
  }

  const safeEvent = safeBitbucketEventLabel(eventKey);
  const isTracked = isTrackedBitbucketEvent(eventKey);

  logger.info("Bitbucket webhook received", {
    event: safeEvent,
    tracked: isTracked,
    uuid: requestUuid ?? "unknown",
    repository: String((payload.repository as Record<string, unknown>)?.full_name ?? "unknown"),
  });

  if (!isTracked) {
    await safeRecordScmDelivery({
      deliveryId: resolveScmDeliveryId("bitbucket", safeEvent, requestUuid, rawBytes),
      eventType: safeEvent,
      repository: String((payload.repository as Record<string, unknown>)?.full_name ?? "unknown"),
      outcome: "ignored",
      reasonCode: WEBHOOK_REASON_CODES.UNTRACKED_EVENT,
    });
    return NextResponse.json(
      { status: "ignored", message: `Event '${safeEvent}' is not tracked` },
      { status: 200 },
    );
  }

  // 9. Route tracked events
  switch (eventKey) {
    case "pullrequest:created":
    case "pullrequest:updated": {
      const pr = payload.pullrequest as Record<string, unknown> | undefined;
      const normalized = normalizeBitbucketPrEvent(eventKey, payload);
      if (!normalized) {
        const deliveryId = resolveScmDeliveryId("bitbucket", eventKey, requestUuid, rawBytes);
        await safeRecordScmDelivery({
          deliveryId,
          eventType: eventKey,
          repository: String(
            (payload.repository as Record<string, unknown>)?.full_name ?? "unknown",
          ),
          outcome: "rejected",
          reasonCode: WEBHOOK_REASON_CODES.INVALID_PAYLOAD,
          error:
            "Invalid Bitbucket pull request payload: missing repository, pull request ID, or head commit SHA.",
        });
        throw new AppError(
          "Invalid Bitbucket pull request payload: missing repository, pull request ID, or head commit SHA.",
          400,
        );
      }

      logger.info("Bitbucket PR event", {
        event: eventKey,
        prId: String(pr?.id ?? ""),
        repositorySlug: normalized.repositorySlug,
        headSha: normalized.headSha,
      });
      return dispatchScmPrWebhook({
        provider: "bitbucket",
        rawEvent: eventKey,
        normalized,
        rawPayload: payload,
        rawBody: rawBytes,
        explicitDeliveryUuid: requestUuid,
        queuedMessage: "Pull request event accepted for processing",
        logger,
      });
    }
    case "repo:push":
    case "repo:refs_changed": {
      logger.info("Bitbucket push event", { event: eventKey });
      return NextResponse.json(
        { status: "received", message: "Push event accepted" },
        { status: 200 },
      );
    }
    case "pullrequest:fulfilled":
    case "pullrequest:rejected": {
      const pr = payload.pullrequest as Record<string, unknown> | undefined;
      logger.info("Bitbucket PR closed", { event: eventKey, prId: String(pr?.id ?? "") });
      return NextResponse.json({ status: "received" }, { status: 200 });
    }
    default:
      return NextResponse.json({ status: "received" }, { status: 200 });
  }
});

export const POST = withRateLimit(handler, {
  limit: 100,
  windowSeconds: 60,
  keyPrefix: "webhook:bitbucket",
});
