import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { LOCALE_COOKIE_NAME, SUPPORTED_LOCALES } from "@/lib/i18n/config";
import { getRequestLocale } from "@/lib/i18n/server";
import { validateRequest } from "@/lib/middleware/validate";
import { localePreferenceBodySchema } from "@/lib/validation/schemas";

export const dynamic = "force-dynamic";

/**
 * GET /api/preferences/locale
 * Returns the active resolved locale for the caller.
 */
export async function GET() {
  const locale = await getRequestLocale();
  return NextResponse.json({ locale, supportedLocales: SUPPORTED_LOCALES });
}

/**
 * POST /api/preferences/locale
 * Persists the caller's chosen locale in an HTTP cookie and, when signed in,
 * saves `preferredLocale` on their User record so it persists across sessions.
 */
export async function POST(req: NextRequest) {
  const validation = await validateRequest(req, { body: localePreferenceBodySchema });
  if (!validation.ok) {
    return validation.response;
  }
  const rawLocale = validation.data.body.locale;

  const session = await auth();
  const userId = session?.user?.id;

  if (userId) {
    try {
      const updateUser = (prisma as unknown as { user?: { update?: (...args: any[]) => any } })
        ?.user?.update;
      if (typeof updateUser === "function") {
        await updateUser({
          where: { id: userId },
          data: { preferredLocale: rawLocale },
        });
      }
    } catch (err) {
      console.warn("[i18n] Failed to persist preferredLocale for user:", err);
    }
  }

  const response = NextResponse.json({
    ok: true,
    locale: rawLocale,
    persistedToUser: Boolean(userId),
  });

  response.cookies.set(LOCALE_COOKIE_NAME, rawLocale, {
    path: "/",
    maxAge: 60 * 60 * 24 * 365,
    sameSite: "lax",
  });

  return response;
}
