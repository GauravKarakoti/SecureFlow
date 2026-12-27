import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import {
  MAX_WEBHOOK_RECOVERY_MAX_ATTEMPTS,
  MAX_WEBHOOK_RECOVERY_WINDOW_MINUTES,
  recoverFailedWebhookDeliveries,
} from "@/lib/webhooks/delivery-recovery";

export const dynamic = "force-dynamic";

const recoveryRequestSchema = z
  .object({
    windowMinutes: z
      .number()
      .int()
      .min(1)
      .max(MAX_WEBHOOK_RECOVERY_WINDOW_MINUTES)
      .optional(),
    maxAttempts: z
      .number()
      .int()
      .min(1)
      .max(MAX_WEBHOOK_RECOVERY_MAX_ATTEMPTS)
      .optional(),
    maxRedeliveriesPerRun: z.number().int().min(1).max(500).optional(),
  })
  .strict();

export async function POST(req: NextRequest) {
  const session = await auth();
  const effectiveUser = await resolveUserWithOrgRole(session?.user);
  if (!session?.user || !can(effectiveUser, null, "webhooks:manage")) {
    return NextResponse.json(
      { error: "Forbidden: Owner role required to manage webhooks" },
      { status: 403 },
    );
  }

  let parsedBody: z.infer<typeof recoveryRequestSchema> = {};
  const rawBody = await req.text().catch(() => "");
  if (rawBody.trim().length > 0) {
    let jsonBody: unknown;
    try {
      jsonBody = JSON.parse(rawBody);
    } catch {
      return NextResponse.json({ error: "Invalid JSON request body" }, { status: 400 });
    }

    const validated = recoveryRequestSchema.safeParse(jsonBody);
    if (!validated.success) {
      return NextResponse.json(
        {
          error: "Invalid webhook recovery parameters",
          issues: validated.error.issues.map((i) => ({
            path: i.path.join("."),
            message: i.message,
          })),
        },
        { status: 400 },
      );
    }
    parsedBody = validated.data;
  }

  try {
    const result = await recoverFailedWebhookDeliveries({
      trigger: "manual",
      triggeredByUserId: session.user.id,
      force: true,
      ...(parsedBody.windowMinutes !== undefined ? { windowMinutes: parsedBody.windowMinutes } : {}),
      ...(parsedBody.maxAttempts !== undefined ? { maxAttempts: parsedBody.maxAttempts } : {}),
      ...(parsedBody.maxRedeliveriesPerRun !== undefined
        ? { maxRedeliveriesPerRun: parsedBody.maxRedeliveriesPerRun }
        : {}),
    });

    const status =
      result.status === "rate_limited" && result.redeliveredCount === 0
        ? 429
        : result.status === "skipped_locked"
          ? 409
          : 200;

    return NextResponse.json(result, { status });
  } catch (err: any) {
    return NextResponse.json(
      { error: err?.message || "Failed to recover GitHub webhook deliveries" },
      { status: 500 },
    );
  }
}

