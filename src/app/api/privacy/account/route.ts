import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { AccountDeletionConfirmationError, deleteMyAccount } from "@/lib/privacy/account-privacy";
import { withRateLimit } from "@/lib/middleware/rate-limit";
import { createLogger } from "@/lib/logger";
import { validateRequest } from "@/lib/middleware/validate";
import { privacyAccountDeleteBodySchema } from "@/lib/validation/schemas";
import { shouldUseSecureAuthCookies } from "@/lib/security/auth-cookies";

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

function clearAuthCookies(response: NextResponse) {
  const defaultSecure = shouldUseSecureAuthCookies();
  for (const name of SESSION_COOKIE_NAMES) {
    const secure = name.startsWith("__Secure-") || defaultSecure;
    if (typeof response.cookies?.set === "function") {
      response.cookies.set(name, "", {
        path: "/",
        maxAge: 0,
        httpOnly: name !== "mock-session",
        sameSite: "lax",
        secure,
      });
    } else {
      const httpOnlyPart = name !== "mock-session" ? "; HttpOnly" : "";
      const securePart = secure ? "; Secure" : "";
      response.headers.append(
        "Set-Cookie",
        `${name}=; Path=/; Max-Age=0; SameSite=Lax${httpOnlyPart}${securePart}`,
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

  const validation = await validateRequest(
    req,
    { body: privacyAccountDeleteBodySchema },
    undefined,
    NO_STORE,
  );
  if (!validation.ok) {
    return validation.response;
  }

  try {
    const result = await deleteMyAccount({
      userId,
      confirmation: validation.data.body.confirmation,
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
