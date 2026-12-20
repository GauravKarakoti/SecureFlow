/**
 * POST /api/webhooks/gitlab
 *
 * GitLab webhook ingestion handler (#1466).
 *
 * Security model:
 * - Validates X-Gitlab-Token via timing-safe comparison before reading the body
 * - Size-limited to 1 MiB before buffering
 * - Idempotency keyed on X-Gitlab-Event + repository.id + object_attributes.id
 * - Rate limited at 100 req/min per source IP
 */

import { NextRequest, NextResponse } from "next/server";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { createLogger } from "@/lib/logger";
import { isServerShuttingDown, webhookShuttingDownResponse } from "@/lib/server/shutdown";
import { readBoundedRequestBody } from "@/lib/request-body";
import { resolveMaxWebhookBodyBytes } from "@/lib/security/webhookGuard";
import { normalizeGitLabPrEvent } from "@/lib/webhooks/scm-pr-normalizer";
import {
  dispatchScmPrWebhook,
  resolveScmDeliveryId,
  safeRecordScmDelivery,
} from "@/lib/webhooks/scm-webhook-dispatch";
import { WEBHOOK_REASON_CODES } from "@/lib/webhooks/delivery-recorder";
import {
  parseGitLabToken,
  parseGitLabEvent,
  parseGitLabEventUuid,
  verifyGitLabToken,
  isTrackedGitLabEvent,
  safeGitLabEventLabel,
  GITLAB_TOKEN_HEADER,
  GITLAB_EVENT_HEADER,
  GITLAB_EVENT_UUID_HEADER,
  GITLAB_MAX_PAYLOAD_BYTES,
} from "@/lib/webhooks/gitlab-verification";

export const dynamic = "force-dynamic";

const logger = createLogger({ context: { component: "webhook-gitlab" } });

const handler = withErrorHandler(async function POST(req: NextRequest) {
  if (isServerShuttingDown()) {
    return webhookShuttingDownResponse();
  }

  // 1. Validate secret is configured
  const secret = process.env.GITLAB_WEBHOOK_TOKEN?.trim();
  if (!secret) {
    throw new AppError("Server misconfiguration: GITLAB_WEBHOOK_TOKEN is not set.", 500);
  }

  const maxBytes = resolveMaxWebhookBodyBytes(
    process.env.WEBHOOK_MAX_BYTES,
    GITLAB_MAX_PAYLOAD_BYTES,
  );

  // 2. Size check before reading any bytes
  const contentLengthHeader = req.headers.get("content-length");
  if (contentLengthHeader) {
    const contentLength = Number(contentLengthHeader.trim());
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      throw new AppError("Webhook payload exceeds the configured size limit", 413);
    }
  }

  // 3. Verify X-Gitlab-Token before reading the body (fail fast)
  const receivedToken = parseGitLabToken(req.headers.get(GITLAB_TOKEN_HEADER));
  if (!receivedToken) {
    logger.warn("GitLab webhook rejected: missing X-Gitlab-Token header");
    throw new AppError("Missing X-Gitlab-Token header", 401);
  }

  if (!verifyGitLabToken(receivedToken, secret)) {
    logger.warn("GitLab webhook rejected: invalid token");
    throw new AppError("Invalid X-Gitlab-Token", 401);
  }

  // 4. Read bounded body (aborts stream early with 413 without full buffering)
  const body = await readBoundedRequestBody(req, maxBytes);

  // 5. Parse JSON payload
  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(body) as Record<string, unknown>;
  } catch {
    throw new AppError("Webhook payload is not valid JSON", 400);
  }

  // 6. Parse event type
  const eventHeader = req.headers.get(GITLAB_EVENT_HEADER);
  const event = parseGitLabEvent(eventHeader);
  if (!event) {
    throw new AppError("Missing X-Gitlab-Event header", 400);
  }

  const safeEvent = safeGitLabEventLabel(event);
  const isTracked = isTrackedGitLabEvent(event);
  const eventUuid = parseGitLabEventUuid(req.headers.get(GITLAB_EVENT_UUID_HEADER));
  const projectSlug =
    String((payload.project as Record<string, unknown>)?.path_with_namespace ?? "").trim() || null;

  logger.info("GitLab webhook received", {
    event: safeEvent,
    tracked: isTracked,
    uuid: eventUuid ?? "unknown",
    projectId: String(
      payload.project_id ?? (payload.project as Record<string, unknown>)?.id ?? "unknown",
    ),
  });

  if (!isTracked) {
    await safeRecordScmDelivery({
      deliveryId: resolveScmDeliveryId("gitlab", safeEvent, eventUuid, body),
      eventType: safeEvent,
      repository: projectSlug,
      outcome: "ignored",
      reasonCode: WEBHOOK_REASON_CODES.UNTRACKED_EVENT,
    });
    return NextResponse.json(
      { status: "ignored", message: `Event '${safeEvent}' is not tracked` },
      { status: 200 },
    );
  }

  // 7. Route tracked events
  switch (event) {
    case "Merge Request Hook": {
      const action = String((payload.object_attributes as Record<string, unknown>)?.action ?? "")
        .trim()
        .toLowerCase();

      if (action === "close" || action === "closed" || action === "merge" || action === "merged") {
        const deliveryId = resolveScmDeliveryId("gitlab", event, eventUuid, body);
        logger.info("GitLab MR closed/merged event", {
          action,
          repositorySlug: projectSlug ?? undefined,
        });
        await safeRecordScmDelivery({
          deliveryId,
          eventType: event,
          action,
          repository: projectSlug,
          outcome: "ignored",
          reasonCode: WEBHOOK_REASON_CODES.METADATA_ONLY,
        });
        return NextResponse.json(
          {
            status: "received",
            message: "Merge request closure event acknowledged",
            deliveryId,
          },
          { status: 200 },
        );
      }

      if (
        action &&
        action !== "open" &&
        action !== "opened" &&
        action !== "update" &&
        action !== "synchronize" &&
        action !== "reopen" &&
        action !== "reopened"
      ) {
        const deliveryId = resolveScmDeliveryId("gitlab", event, eventUuid, body);
        logger.info("GitLab MR action not scanned", {
          action: "untracked",
          repositorySlug: projectSlug ?? undefined,
        });
        await safeRecordScmDelivery({
          deliveryId,
          eventType: event,
          action: "untracked",
          repository: projectSlug,
          outcome: "ignored",
          reasonCode: WEBHOOK_REASON_CODES.UNTRACKED_ACTION,
        });
        return NextResponse.json(
          {
            status: "ignored",
            message: "Merge request action is not scanned",
            deliveryId,
          },
          { status: 200 },
        );
      }

      const normalized = normalizeGitLabPrEvent(payload);
      if (!normalized) {
        const deliveryId = resolveScmDeliveryId("gitlab", event, eventUuid, body);
        await safeRecordScmDelivery({
          deliveryId,
          eventType: event,
          action: action || null,
          repository: projectSlug,
          outcome: "rejected",
          reasonCode: WEBHOOK_REASON_CODES.INVALID_PAYLOAD,
          error:
            "Invalid GitLab merge request payload: missing project, merge request IID, or head commit SHA.",
        });
        throw new AppError(
          "Invalid GitLab merge request payload: missing project, merge request IID, or head commit SHA.",
          400,
        );
      }

      logger.info("GitLab MR event", {
        action,
        repositorySlug: normalized.repositorySlug,
        prNumber: normalized.prNumber,
        headSha: normalized.headSha,
      });
      return dispatchScmPrWebhook({
        provider: "gitlab",
        rawEvent: event,
        normalized,
        rawPayload: payload,
        rawBody: body,
        explicitDeliveryUuid: eventUuid,
        queuedMessage: "Merge request event accepted for processing",
        logger,
      });
    }
    case "Push Hook": {
      const ref = payload.ref as string | undefined;
      logger.info("GitLab push event", { ref });
      return NextResponse.json(
        { status: "received", message: "Push event accepted" },
        { status: 200 },
      );
    }
    case "Pipeline Hook": {
      const pipelineStatus = String(
        (payload.object_attributes as Record<string, unknown>)?.status ?? "",
      );
      logger.info("GitLab pipeline event", { pipelineStatus });
      return NextResponse.json(
        { status: "received", message: "Pipeline event accepted" },
        { status: 200 },
      );
    }
    default:
      return NextResponse.json({ status: "received" }, { status: 200 });
  }
});

export const POST = withRateLimit(handler, {
  limit: 100,
  windowSeconds: 60,
  keyPrefix: "webhook:gitlab",
});
