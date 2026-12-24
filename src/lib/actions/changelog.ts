"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import {
  compareVersions,
  getChangelogEntries,
  getLatestChangelogVersion,
  isValidSemver,
  normalizeVersion,
  resolveWhatsNewState,
  type WhatsNewState,
} from "@/lib/changelog";

/**
 * Loads the signed-in user's What's New changelog state (#3080).
 *
 * When a user record exists with `lastSeenChangelogVersion === null` (e.g. a
 * user's first login before a baseline was recorded), silently records the
 * current latest version as their baseline and returns zero unread entries so
 * no panel appears for new users on first login.
 */
export async function getWhatsNewForUser(overrideUserId?: string | null): Promise<WhatsNewState> {
  const entries = getChangelogEntries();

  let userId = overrideUserId ?? null;
  if (!userId) {
    try {
      const session = await auth();
      userId = session?.user?.id ?? null;
    } catch {
      userId = null;
    }
  }

  if (!userId) {
    return resolveWhatsNewState({ isNewUser: true }, entries);
  }

  try {
    const findUnique = (
      prisma as unknown as {
        user?: {
          findUnique?: (args: {
            where: { id: string };
            select: { lastSeenChangelogVersion: true };
          }) => Promise<{ lastSeenChangelogVersion?: string | null } | null>;
        };
      }
    )?.user?.findUnique;

    if (typeof findUnique !== "function") {
      return resolveWhatsNewState({ isNewUser: true }, entries);
    }

    const userRecord = await findUnique({
      where: { id: userId },
      select: { lastSeenChangelogVersion: true },
    });

    if (!userRecord) {
      return resolveWhatsNewState({ isNewUser: true }, entries);
    }

    const state = resolveWhatsNewState(
      { lastSeenVersion: userRecord.lastSeenChangelogVersion ?? null },
      entries,
    );

    if (state.shouldInitializeBaseline) {
      const updateUser = (
        prisma as unknown as {
          user?: { update?: (args: any) => Promise<unknown> };
        }
      )?.user?.update;
      if (typeof updateUser === "function") {
        await updateUser({
          where: { id: userId },
          data: { lastSeenChangelogVersion: state.latestVersion },
        }).catch(() => {});
      }
    }

    return state;
  } catch (err) {
    console.warn("[Changelog] Failed to resolve What's New state:", (err as Error)?.message);
    return resolveWhatsNewState({ isNewUser: true }, entries);
  }
}

/**
 * Updates `lastSeenChangelogVersion` for the signed-in user once the What's New
 * panel has been opened (#3080).
 */
export async function markWhatsNewAsRead(
  requestedVersion?: string | null,
  overrideUserId?: string | null,
): Promise<{ ok: boolean; lastSeenVersion?: string; error?: string }> {
  let userId = overrideUserId ?? null;
  if (!userId) {
    const session = await auth();
    userId = session?.user?.id ?? null;
  }
  if (!userId) {
    return { ok: false, error: "Authentication required." };
  }

  const latestVersion = getLatestChangelogVersion();
  let targetVersion = latestVersion;

  if (requestedVersion !== undefined && requestedVersion !== null && requestedVersion !== "") {
    if (!isValidSemver(requestedVersion)) {
      return { ok: false, error: "Invalid semantic version." };
    }
    const normalized = normalizeVersion(requestedVersion);
    targetVersion = compareVersions(normalized, latestVersion) > 0 ? latestVersion : normalized;
  }

  try {
    const updateUser = (
      prisma as unknown as {
        user?: { update?: (args: any) => Promise<unknown> };
      }
    )?.user?.update;

    if (typeof updateUser === "function") {
      await updateUser({
        where: { id: userId },
        data: { lastSeenChangelogVersion: targetVersion },
      });
    }

    try {
      revalidatePath("/dashboard");
      revalidatePath("/dashboard/whats-new");
    } catch {
      // Safe outside Next.js request context (e.g. unit tests)
    }

    return { ok: true, lastSeenVersion: targetVersion };
  } catch (err) {
    console.error("[Changelog] Failed to mark entries as read:", (err as Error)?.message);
    return { ok: false, error: "Failed to persist read state." };
  }
}
