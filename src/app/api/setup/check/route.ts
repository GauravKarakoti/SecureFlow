import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getSessionWithGitHubToken } from "@/lib/github/user-access-token";
import { checkGitHubSetup } from "@/lib/github/setup-check";
import { scrubSensitiveData } from "@/lib/redaction";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { createLogger } from "@/lib/logger";

export const dynamic = "force-dynamic";

const log = createLogger({ context: { component: "api-setup-check" } });

const NO_STORE = { "Cache-Control": "no-store" } as const;

const checkSetupBodySchema = z
  .object({
    installationId: z
      .union([z.number().int().positive(), z.string().trim().regex(/^\d+$/)])
      .optional(),
  })
  .strict();

async function parseInstallationId(req: NextRequest): Promise<
  | {
      ok: true;
      installationId?: string | number;
    }
  | {
      ok: false;
      message: string;
    }
> {
  if (req.method === "GET") {
    const raw = req.nextUrl?.searchParams?.get("installation_id")?.trim();
    if (!raw) return { ok: true };
    if (!/^\d+$/.test(raw)) {
      return { ok: false, message: "installation_id must be a positive integer" };
    }
    return { ok: true, installationId: Number(raw) };
  }

  let bodyText = "";
  try {
    bodyText = await req.text();
  } catch {
    return { ok: true };
  }

  if (!bodyText.trim()) {
    return { ok: true };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(bodyText);
  } catch {
    return { ok: false, message: "Invalid JSON request body" };
  }

  const parsed = checkSetupBodySchema.safeParse(parsedJson);
  if (!parsed.success) {
    return {
      ok: false,
      message: parsed.error.issues[0]?.message || "Invalid request payload",
    };
  }

  return { ok: true, installationId: parsed.data.installationId };
}

async function handler(req: NextRequest) {
  const { session, githubAccessToken } = await getSessionWithGitHubToken();

  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401, headers: NO_STORE });
  }

  const parsedParams = await parseInstallationId(req);
  if (!parsedParams.ok) {
    return NextResponse.json({ error: parsedParams.message }, { status: 400, headers: NO_STORE });
  }

  try {
    const user = session.user as {
      id: string;
      githubLogin?: string | null;
      roles?: string[];
    };
    const isAdmin = Array.isArray(user.roles) && user.roles.includes("ADMIN");

    const report = await checkGitHubSetup({
      userId: user.id,
      githubLogin: user.githubLogin ?? null,
      accessToken: githubAccessToken ?? null,
      installationId: parsedParams.installationId,
      isAdmin,
    });

    const sanitizedReport = report.error
      ? {
          ...report,
          error: {
            ...report.error,
            message: scrubSensitiveData(report.error.message),
          },
        }
      : report;

    return NextResponse.json(sanitizedReport, { status: 200, headers: NO_STORE });
  } catch (error) {
    log.error("Setup diagnostics check failed unexpectedly", { error });
    return NextResponse.json(
      { error: "Failed to run setup diagnostics" },
      { status: 500, headers: NO_STORE },
    );
  }
}

export const POST = withRateLimit(
  handler as (req: NextRequest, ...args: unknown[]) => Promise<NextResponse>,
  { limit: 20, windowSeconds: 60, keyPrefix: "setup-check:ip" },
) as (req: NextRequest) => Promise<NextResponse>;

export const GET = withRateLimit(
  handler as (req: NextRequest, ...args: unknown[]) => Promise<NextResponse>,
  { limit: 20, windowSeconds: 60, keyPrefix: "setup-check:ip" },
) as (req: NextRequest) => Promise<NextResponse>;
