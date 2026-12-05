import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { AccountDeletionConfirmationError, deleteMyAccount } from "@/lib/privacy/account-privacy";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { createLogger } from "@/lib/logger";

export const dynamic = "force-dynamic";

const log = createLogger({ context: { component: "api-privacy-account" } });
const NO_STORE = { "Cache-Control": "no-store" } as const;

const SESSION_COOKIE_NAMES = [
  "authjs.session-token",
  "__Secure-authjs.session-token",
  "next-auth.session-token",
  "__Secure-next-auth.session-token",
  "mock-session",
] as const;

const deleteAccountSchema = z
  .object({
    confirmation: z.string().trim().min(1, "Please type your account name to confirm deletion."),
  })
  .strict();

function clearAuthCookies(response: NextResponse) {
  for (const name of SESSION_COOKIE_NAMES) {
    if (typeof response.cookies?.set === "function") {
      response.cookies.set(name, "", {
        path: "/",
        maxAge: 0,
        httpOnly: name !== "mock-session",
        sameSite: "lax",
      });
    } else {
      const httpOnlyPart = name !== "mock-session" ? "; HttpOnly" : "";
      response.headers.append(
        "Set-Cookie",
        `${name}=; Path=/; Max-Age=0; SameSite=Lax${httpOnlyPart}`,
      );
    }
  }
}

async function handler(req: NextRequest) {
  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401, headers: NO_STORE });
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON request body" },
      { status: 400, headers: NO_STORE },
    );
  }

  const parsed = deleteAccountSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: parsed.error.issues[0]?.message || "Invalid confirmation payload" },
      { status: 400, headers: NO_STORE },
    );
  }

  try {
    const result = await deleteMyAccount({
      userId,
      confirmation: parsed.data.confirmation,
    });

    const response = NextResponse.json(result, { status: 200, headers: NO_STORE });
    clearAuthCookies(response);
    return response;
  } catch (error) {
    if (
      error instanceof AccountDeletionConfirmationError ||
      (error instanceof Error && error.name === "AccountDeletionConfirmationError")
    ) {
      return NextResponse.json({ error: error.message }, { status: 400, headers: NO_STORE });
    }
    log.error("Self-service account deletion failed", { error });
    return NextResponse.json(
      { error: "Failed to delete account" },
      { status: 500, headers: NO_STORE },
    );
  }
}

export const DELETE = withRateLimit(
  handler as (req: NextRequest, ...args: unknown[]) => Promise<NextResponse>,
  { limit: 5, windowSeconds: 60, keyPrefix: "privacy:account-delete:ip" },
) as (req: NextRequest) => Promise<NextResponse>;
