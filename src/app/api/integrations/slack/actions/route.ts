import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { readBoundedRequestBytes } from "@/lib/request-body";
import {
  DEFAULT_SLACK_TIMESTAMP_TOLERANCE_SECONDS,
  handleSlackInteractiveAction,
  parseSlackInteractionBody,
  parseSlackInteractionPayload,
  SLACK_INTERACTION_ACTION_IDS,
  verifySlackRequestSignature,
} from "@/lib/integrations/slack-actions";

const MAX_SLACK_ACTION_BODY_BYTES = 1024 * 1024; // 1 MiB

async function getHandler(_req: NextRequest) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  return NextResponse.json(
    {
      endpoint: "/api/integrations/slack/actions",
      interactiveActionsEnabled: Boolean(process.env.SLACK_SIGNING_SECRET?.trim()),
      supportedActions: Object.values(SLACK_INTERACTION_ACTION_IDS),
      replayWindowSeconds: DEFAULT_SLACK_TIMESTAMP_TOLERANCE_SECONDS,
    },
    { status: 200, headers: { "Cache-Control": "private, no-store" } },
  );
}

async function postHandler(req: NextRequest) {
  let rawBody: string;
  try {
    const read = await readBoundedRequestBytes(req, MAX_SLACK_ACTION_BODY_BYTES);
    rawBody = Buffer.from(read).toString("utf8");
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : "Request body too large";
    const status = /limit|large|exceed/i.test(message) ? 413 : 400;
    return NextResponse.json({ error: message }, { status });
  }

  const verification = await verifySlackRequestSignature({
    rawBody,
    signatureHeader: req.headers.get("x-slack-signature"),
    timestampHeader: req.headers.get("x-slack-request-timestamp"),
    signingSecret: process.env.SLACK_SIGNING_SECRET,
  });

  if (!verification.valid) {
    return NextResponse.json(
      { error: verification.error, reasonCode: verification.reasonCode },
      { status: verification.statusCode },
    );
  }

  let rawPayload: unknown;
  try {
    rawPayload = parseSlackInteractionBody(rawBody, req.headers.get("content-type"));
  } catch {
    return NextResponse.json(
      { error: "Invalid Slack interaction payload format." },
      { status: 400 },
    );
  }

  if (
    rawPayload &&
    typeof rawPayload === "object" &&
    (rawPayload as { type?: string }).type === "url_verification"
  ) {
    return NextResponse.json({
      challenge: (rawPayload as { challenge?: string }).challenge ?? "",
    });
  }

  const parsed = parseSlackInteractionPayload(rawPayload);
  if (!parsed) {
    return NextResponse.json(
      { error: "Unsupported or malformed Slack interactive payload." },
      { status: 400 },
    );
  }

  const result = await handleSlackInteractiveAction({
    parsed,
    db: prisma as any,
  });

  return NextResponse.json(result.slackResponseBody, { status: result.statusCode });
}

export const GET = withRateLimit(getHandler, {
  limit: 60,
  windowSeconds: 60,
  keyPrefix: "slack:actions:status",
});

export const POST = withRateLimit(postHandler, {
  limit: 60,
  windowSeconds: 60,
  keyPrefix: "slack:actions",
});

export const dynamic = "force-dynamic";
