import type { NextAuthConfig } from "next-auth";
import GitHub from "next-auth/providers/github";
import { buildAuthCookieConfigFromEnv } from "@/lib/security/auth-cookies";

const authCookieConfig = buildAuthCookieConfigFromEnv();

export default {
  trustHost: true,
  useSecureCookies: authCookieConfig.useSecureCookies,
  cookies: authCookieConfig.cookies,
  providers: [
    GitHub({
      clientId: process.env.GITHUB_CLIENT_ID,
      clientSecret: process.env.GITHUB_CLIENT_SECRET,
      authorization: {
        params: {
          prompt: "consent",
          access_type: "offline",
          response_type: "code",
        },
      },
      profile(profile) {
        return {
          id: String(profile.id),
          name: profile.name ?? profile.login,
          email: profile.email,
          image: profile.avatar_url,
          githubLogin: profile.login,
        };
      },
    }),
  ],
  session: {
    strategy: "jwt",
    maxAge: 365 * 24 * 60 * 60, // 1 year access token
  },
  pages: {
    signIn: "/login",
  },
  callbacks: {
    async jwt({ token, account, user, trigger, session }: any) {
      if (trigger === "update" && session?.codename) {
        token.codename = session.codename;
      }

      // Initial sign in
      if (account && user) {
        return {
          ...token,
          accessToken: account.access_token,
          refreshToken: account.refresh_token,
          accessTokenExpires: account.expires_at ? account.expires_at * 1000 : 0,
          userId: user.id,
          codename: (user as any).codename ?? token.codename ?? null,
          roles: (user as any).roles || token.roles || [],
          preferredLocale: (user as any).preferredLocale ?? token.preferredLocale ?? "en",
          organizationRole: (user as any).organizationRole ?? token.organizationRole ?? null,
        };
      }

      // Return previous token if the access token has not expired yet
      const accessTokenExpires = token.accessTokenExpires as number;
      if (!accessTokenExpires || Date.now() < accessTokenExpires) {
        return token;
      }

      // If there is no valid refresh token (e.g., standard non-expiring GitHub OAuth), avoid unnecessary requests
      if (!token.refreshToken || typeof token.refreshToken !== "string") {
        return token;
      }

      // Access token has expired, try to update it
      try {
        const response = await fetch("https://github.com/login/oauth/access_token", {
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Accept: "application/json",
          },
          body: new URLSearchParams({
            client_id: process.env.GITHUB_CLIENT_ID!,
            client_secret: process.env.GITHUB_CLIENT_SECRET!,
            grant_type: "refresh_token",
            refresh_token: token.refreshToken,
          }),
          method: "POST",
        });

        const refreshedTokens = await response.json();

        // GitHub can return 200 OK with error in the body
        if (!response.ok || refreshedTokens.error) {
          throw new Error(
            refreshedTokens.error_description || refreshedTokens.error || "Token refresh failed",
          );
        }

        // Verify required fields are present before using them
        if (!refreshedTokens.access_token || !refreshedTokens.expires_in) {
          throw new Error("Invalid token response: missing access_token or expires_in");
        }

        const { error: _error, ...restToken } = token;
        return {
          ...restToken,
          accessToken: refreshedTokens.access_token,
          accessTokenExpires: Date.now() + Number(refreshedTokens.expires_in) * 1000,
          refreshToken: refreshedTokens.refresh_token ?? token.refreshToken,
        };
      } catch (error) {
        console.error("Token refresh failed:", error);
        return {
          ...token,
          error: "RefreshAccessTokenError",
          // Backoff for 60 seconds to prevent hammering GitHub OAuth endpoint on every request
          accessTokenExpires: Date.now() + 60 * 1000,
        };
      }
    },
    async session({ session, token }: any) {
      // ⭐ Ensure session exists
      if (!session) {
        return session;
      }

      // ⭐ Check both session.user AND token before destructuring
      if (session?.user && token) {
        session.user.id = token.userId || token.sub || "";
        (session.user as any).codename = token.codename || "";
        (session.user as any).roles = token.roles || [];
        (session.user as any).preferredLocale = token.preferredLocale ?? "en";
        (session.user as any).organizationRole = token.organizationRole ?? null;
      }
      // The session object is public: `/api/auth/session` serves it to the
      // browser and the root layout embeds it in the page for SessionProvider.
      // The GitHub access and refresh tokens stay in the encrypted JWT, and
      // server code reads the access token through
      // `@/lib/github/user-access-token` instead.
      return {
        ...session,
        ...(token?.sessionId ? { sessionId: String(token.sessionId) } : {}),
        error: token?.error,
      };
    },
  },
} satisfies NextAuthConfig;
