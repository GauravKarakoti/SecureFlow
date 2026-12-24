import NextAuth from "next-auth";
import Credentials from "next-auth/providers/credentials";
import { PrismaAdapter } from "@auth/prisma-adapter";
import prisma from "@/lib/prisma";
import authConfig from "./auth.config";
import { isMockAuthEnabled } from "@/lib/mock-auth";
import { captureGitHubAccessToken } from "@/lib/github/oauth-token-capture";
import { isUserSessionRevoked } from "@/lib/privacy/session-revocation";
import { consumeSsoLoginTicket } from "@/lib/auth/sso";
import {
  createUserSessionRecord,
  isUserSessionActive,
  SESSION_TOUCH_INTERVAL_MS,
  touchUserSession,
} from "@/lib/auth/sessions";
import { getLatestChangelogVersion } from "@/lib/changelog";

async function readSafeRequestHeaders(): Promise<Headers | null> {
  try {
    const { headers } = await import("next/headers");
    return await headers();
  } catch {
    return null;
  }
}

const CITIES = [
  "Tokyo",
  "Denver",
  "Helsinki",
  "Nairobi",
  "Berlin",
  "Rio",
  "Moscow",
  "Oslo",
  "Bogota",
  "Palermo",
];

/**
 * How long roles copied into the JWT are trusted before they are re-read.
 *
 * Every admin check — the proxy guard, `/admin`'s layout, `requireAdmin` in the
 * admin server actions, `/api/admin/export` — reads `session.user.roles`, which
 * comes from the token. The token only re-read the database when its roles were
 * empty, its codename was missing or the client called `update()`, none of
 * which happens to an established admin. So demoting an admin (or deleting the
 * user) had no effect on their session, and sessions last a year. With this,
 * a change in the database reaches the session within the interval.
 */
export const ROLES_REFRESH_INTERVAL_MS = 5 * 60 * 1000;

const nextAuthResult = NextAuth({
  // Spread authConfig first to inherit providers, pages, and base session logic
  ...authConfig,
  providers: [
    ...authConfig.providers,
    Credentials({
      id: "sso",
      name: "Enterprise SSO",
      credentials: {
        ticket: { label: "SSO Ticket", type: "text" },
      },
      async authorize(credentials) {
        const ticket = typeof credentials?.ticket === "string" ? credentials.ticket : "";
        const verified = consumeSsoLoginTicket(ticket);
        if (!verified) return null;
        return {
          id: verified.id,
          email: verified.email,
          name: verified.name,
          roles: [verified.role],
          organizationRole:
            verified.role === "OWNER" || verified.role === "ADMIN" || verified.role === "VIEWER"
              ? verified.role
              : null,
        } as any;
      },
    }),
  ],
  adapter: {
    ...PrismaAdapter(prisma),
    createUser: async (user: any) => {
      return prisma.user.create({
        data: {
          id: user.id,
          name: user.name ?? null,
          email: user.email ?? null,
          emailVerified: user.emailVerified ?? null,
          image: user.image ?? null,
          githubLogin: user.githubLogin ?? null,
          codename: null,
          lastSeenChangelogVersion: getLatestChangelogVersion(),
          organizationMembership: {
            create: {
              role: "OWNER",
            },
          },
          roles: {
            create: [
              {
                role: {
                  connectOrCreate: {
                    where: { name: "USER" },
                    create: { name: "USER", description: "Standard user access" },
                  },
                },
              },
            ],
          },
        },
      }) as any;
    },
  },
  session: {
    ...authConfig.session,
    strategy: "jwt",
    maxAge: 365 * 24 * 60 * 60, // 1 Year
  },
  callbacks: {
    ...authConfig.callbacks,
    async redirect({ url, baseUrl }: { url: string; baseUrl: string }) {
      if (url.startsWith("/")) return `${baseUrl}${url}`;

      try {
        const target = new URL(url);
        if (target.origin === new URL(baseUrl).origin) return url;
      } catch {}

      return `${baseUrl}/dashboard`;
    },
    async session(params: any) {
      const tokenUserId = params.token?.userId || params.token?.sub;
      if (
        !params.token ||
        params.token.deleted ||
        params.token.revoked ||
        !tokenUserId ||
        (await isUserSessionRevoked(String(tokenUserId))) ||
        !(await isUserSessionActive({
          userId: String(tokenUserId),
          sessionId: params.token.sessionId ? String(params.token.sessionId) : null,
          issuedAt:
            typeof params.token.sessionIssuedAt === "number" ? params.token.sessionIssuedAt : null,
        }))
      ) {
        return null;
      }
      // The provider token goes to a server-side caller that asked for it via
      // `getSessionWithGitHubToken`, and never into the returned session,
      // which is public. See `@/lib/github/oauth-token-capture`.
      captureGitHubAccessToken(params.token?.accessToken);
      return authConfig.callbacks.session(params);
    },
    async jwt(params: any) {
      const { token, user, account, trigger } = params;

      if (token?.deleted) {
        return {
          ...token,
          deleted: true,
          userId: "",
          sub: "",
          roles: [],
          codename: null,
          accessToken: undefined,
          refreshToken: undefined,
        };
      }

      // 1. Initial sign-in: Hydrate token with initial login properties & tracked session (#2729)
      if (account && user) {
        token.accessToken = account.access_token;
        token.userId = user.id;
        token.codename = user.codename ?? null;
        const reqHeaders = await readSafeRequestHeaders();
        const createdSession = await createUserSessionRecord({
          userId: user.id,
          headers: reqHeaders,
        });
        token.sessionId = createdSession.sessionId;
        token.sessionIssuedAt = createdSession.createdAt.getTime();
        token.sessionLastSeenAt = createdSession.lastSeenAt.getTime();
      }

      // 2. Fetch roles and codename if missing OR if a session update is triggered
      const userId = (token.userId || user?.id || token.sub) as string | undefined;
      if (
        userId &&
        ((await isUserSessionRevoked(userId)) ||
          !(await isUserSessionActive({
            userId,
            sessionId: token.sessionId ? String(token.sessionId) : null,
            issuedAt: typeof token.sessionIssuedAt === "number" ? token.sessionIssuedAt : null,
          })))
      ) {
        return {
          ...token,
          deleted: true,
          revoked: true,
          userId: "",
          sub: "",
          roles: [],
          codename: null,
          sessionId: undefined,
          accessToken: undefined,
          refreshToken: undefined,
        };
      }

      if (
        userId &&
        token.sessionId &&
        !(account && user) &&
        (typeof token.sessionLastSeenAt !== "number" ||
          Date.now() - token.sessionLastSeenAt >= SESSION_TOUCH_INTERVAL_MS)
      ) {
        token.sessionLastSeenAt = Date.now();
        await touchUserSession({
          sessionId: String(token.sessionId),
          userId,
          headers: await readSafeRequestHeaders(),
        });
      }

      const rolesStale =
        typeof token.rolesCheckedAt !== "number" ||
        Date.now() - token.rolesCheckedAt >= ROLES_REFRESH_INTERVAL_MS;
      if (
        userId &&
        (!token.roles ||
          token.roles.length === 0 ||
          !token.codename ||
          trigger === "update" ||
          rolesStale)
      ) {
        const dbUser = await prisma.user.findUnique({
          where: { id: userId },
          include: {
            roles: { include: { role: true } },
            organizationMembership: { select: { role: true } },
          },
        });

        if (!dbUser) {
          token.deleted = true;
          token.userId = "";
          token.sub = "";
          token.roles = [];
          token.rolesCheckedAt = Date.now();
          token.codename = null;
          token.accessToken = undefined;
          token.refreshToken = undefined;
          return token;
        }

        token.roles = dbUser?.roles.map((r: any) => r.role.name) || [];
        token.preferredLocale = (dbUser as any)?.preferredLocale ?? token.preferredLocale ?? "en";
        token.organizationRole = dbUser?.organizationMembership?.role ?? null;
        token.rolesCheckedAt = Date.now();

        // Sync codename from database or session payload
        if (dbUser?.codename) {
          token.codename = dbUser.codename;
        } else if (params.session?.codename) {
          token.codename = params.session.codename;
        } else if (trigger === "update" && !dbUser?.codename) {
          token.codename = null;
        }
      }

      // Defer to authConfig jwt callback to handle the GitHub access token refresh
      if (authConfig.callbacks?.jwt) {
        // Pass the updated roles down the chain
        const finalUser = user
          ? {
              ...user,
              roles: token.roles,
              preferredLocale: token.preferredLocale,
              organizationRole: token.organizationRole ?? null,
            }
          : undefined;
        return authConfig.callbacks.jwt({ ...params, token, user: finalUser });
      }

      return token;
    },
  },
});

export const handlers = nextAuthResult.handlers;
export const signIn = nextAuthResult.signIn;
export const signOut = nextAuthResult.signOut;
export const auth = async (...args: any[]) => {
  const resolveSession = async () => {
    if (isMockAuthEnabled()) {
      let mockSessionCookie: string | undefined;
      try {
        const { cookies } = await import("next/headers");
        const cookieStore = await cookies();
        mockSessionCookie = cookieStore.get("mock-session")?.value;
      } catch {
        // Ignore if called outside of request context (like early static build phase)
      }

      if (mockSessionCookie === "admin") {
        return {
          user: {
            id: "mock-admin-id",
            name: "Mock Admin",
            email: "admin@secureflow.test",
            roles: ["ADMIN", "USER"],
            organizationRole: "OWNER",
            codename: "Professor",
          },
          expires: new Date(Date.now() + 3600 * 1000).toISOString(),
        } as any;
      } else if (mockSessionCookie === "user") {
        return {
          user: {
            id: "mock-user-id",
            name: "Mock User",
            email: "user@secureflow.test",
            roles: ["USER"],
            organizationRole: "OWNER",
            codename: "Rio",
          },
          expires: new Date(Date.now() + 3600 * 1000).toISOString(),
        } as any;
      } else if (mockSessionCookie === "none") {
        return null;
      }
    }
    return (nextAuthResult.auth as any)(...args);
  };

  const resolved = await resolveSession();
  const resolvedUserId = resolved?.user?.id as string | undefined;
  if (!resolvedUserId) {
    return null;
  }

  if (
    (await isUserSessionRevoked(resolvedUserId)) ||
    !(await isUserSessionActive({
      userId: resolvedUserId,
      sessionId: (resolved as any)?.sessionId ? String((resolved as any).sessionId) : null,
    }))
  ) {
    return null;
  }

  if (
    process.env.NEXT_PUBLIC_MOCK_DB !== "true" &&
    typeof prisma?.user?.findUnique === "function"
  ) {
    try {
      const stillExists = await prisma.user.findUnique({
        where: { id: resolvedUserId },
        select: { id: true },
      });
      if (!stillExists) {
        return null;
      }
    } catch {
      // Preserve session if read fails transiently unless explicitly revoked
    }
  }

  return resolved;
};
