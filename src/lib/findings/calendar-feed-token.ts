import crypto from "node:crypto";
import prisma from "@/lib/prisma";

export const CALENDAR_FEED_TOKEN_PREFIX = "sfcal_";
export const CALENDAR_FEED_PREFIX_LENGTH = 14;

export interface CalendarFeedTokenStatus {
  hasToken: boolean;
  tokenPrefix: string | null;
  createdAt: Date | null;
}

export interface GeneratedCalendarFeedToken {
  token: string;
  tokenPrefix: string;
  tokenHash: string;
}

export function hashCalendarFeedToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

export function generateCalendarFeedToken(): GeneratedCalendarFeedToken {
  const token = `${CALENDAR_FEED_TOKEN_PREFIX}${crypto.randomBytes(32).toString("hex")}`;
  return {
    token,
    tokenPrefix: token.slice(0, CALENDAR_FEED_PREFIX_LENGTH),
    tokenHash: hashCalendarFeedToken(token),
  };
}

export async function getCalendarFeedTokenStatus(userId: string): Promise<CalendarFeedTokenStatus> {
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: {
      calendarFeedTokenHash: true,
      calendarFeedTokenPrefix: true,
      calendarFeedTokenCreatedAt: true,
    },
  });

  if (!user || !user.calendarFeedTokenHash) {
    return { hasToken: false, tokenPrefix: null, createdAt: null };
  }

  return {
    hasToken: true,
    tokenPrefix: user.calendarFeedTokenPrefix ?? null,
    createdAt: user.calendarFeedTokenCreatedAt ?? null,
  };
}

export async function regenerateCalendarFeedToken(userId: string): Promise<{
  token: string;
  tokenPrefix: string;
  createdAt: Date;
}> {
  const generated = generateCalendarFeedToken();
  const now = new Date();

  await prisma.user.update({
    where: { id: userId },
    data: {
      calendarFeedTokenHash: generated.tokenHash,
      calendarFeedTokenPrefix: generated.tokenPrefix,
      calendarFeedTokenCreatedAt: now,
    },
  });

  return {
    token: generated.token,
    tokenPrefix: generated.tokenPrefix,
    createdAt: now,
  };
}

export async function revokeCalendarFeedToken(userId: string): Promise<void> {
  await prisma.user.update({
    where: { id: userId },
    data: {
      calendarFeedTokenHash: null,
      calendarFeedTokenPrefix: null,
      calendarFeedTokenCreatedAt: null,
    },
  });
}

export async function authenticateCalendarFeedToken(
  rawToken: string | null | undefined,
): Promise<{ userId: string } | null> {
  if (!rawToken || typeof rawToken !== "string") return null;
  const trimmed = rawToken.trim();
  if (!trimmed.startsWith(CALENDAR_FEED_TOKEN_PREFIX) || trimmed.length < 24) {
    return null;
  }

  const tokenHash = hashCalendarFeedToken(trimmed);
  const user = await prisma.user.findUnique({
    where: { calendarFeedTokenHash: tokenHash },
    select: { id: true },
  });

  if (!user) return null;
  return { userId: user.id };
}
