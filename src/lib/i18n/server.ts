import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import {
  DEFAULT_LOCALE,
  LOCALE_COOKIE_NAME,
  isSupportedLocale,
  normalizeLocale,
  type Locale,
} from "./config";
import { createTranslator } from "./messages";

/**
 * Resolves the active locale for a Next.js App Router server request:
 * 1. Explicit `secureflow-locale` cookie (instant sync after switcher change)
 * 2. Signed-in user's persisted `User.preferredLocale` in Postgres
 * 3. Default `"en"`
 *
 * Safely handles unit-test or static-build contexts where `next/headers` or
 * `prisma.user` mocks are absent.
 */
export async function getRequestLocale(existingSession?: any): Promise<Locale> {
  try {
    const { cookies } = await import("next/headers");
    const cookieStore = await cookies();
    const cookieLocale = cookieStore.get(LOCALE_COOKIE_NAME)?.value;
    if (cookieLocale && isSupportedLocale(cookieLocale)) {
      return normalizeLocale(cookieLocale);
    }
  } catch {
    // Outside request context or unit test without next/headers mock
  }

  try {
    const session = existingSession !== undefined ? existingSession : await auth();
    const sessionLocale = (session?.user as { preferredLocale?: string | null } | undefined)
      ?.preferredLocale;
    if (sessionLocale && isSupportedLocale(sessionLocale)) {
      return normalizeLocale(sessionLocale);
    }

    const userId = session?.user?.id;
    const findUnique = (prisma as unknown as { user?: { findUnique?: (...args: any[]) => any } })
      ?.user?.findUnique;
    if (userId && typeof findUnique === "function") {
      const dbUser = await findUnique({
        where: { id: userId },
        select: { preferredLocale: true },
      });
      if (dbUser?.preferredLocale && isSupportedLocale(dbUser.preferredLocale)) {
        return normalizeLocale(dbUser.preferredLocale);
      }
    }
  } catch {
    // Ignore DB or auth lookup failures in partial unit test environments
  }

  return DEFAULT_LOCALE;
}

/**
 * Server-side translation helper matching `next-intl`'s `getTranslations` API.
 */
export async function getTranslations(namespace?: string, explicitLocale?: Locale) {
  const locale = explicitLocale ?? (await getRequestLocale());
  return createTranslator(locale, namespace);
}
