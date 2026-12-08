/**
 * Authentication cookie security policy for Auth.js / NextAuth.
 *
 * Ensures production deployments explicitly enforce `HttpOnly`, `SameSite=Lax`,
 * `Path=/`, and `Secure` attributes (with `__Secure-` / `__Host-` cookie prefixes)
 * rather than relying solely on request-scheme heuristics behind reverse proxies.
 */

export const AUTH_COOKIE_DEFAULTS = {
  httpOnly: true,
  sameSite: "lax" as const,
  path: "/",
} as const;

const OAUTH_EPHEMERAL_COOKIE_MAX_AGE_SECONDS = 15 * 60;

function firstNonEmptyUrl(env: Record<string, string | undefined>): string | undefined {
  for (const key of ["AUTH_URL", "NEXTAUTH_URL", "NEXT_PUBLIC_APP_URL"] as const) {
    const raw = env[key]?.trim();
    if (raw) return raw;
  }
  return undefined;
}

function isLocalHttpUrl(rawUrl: string | undefined): boolean {
  if (!rawUrl) return false;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:") return false;
    return (
      parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "[::1]"
    );
  } catch {
    return false;
  }
}

function isHttpsUrl(rawUrl: string | undefined): boolean {
  if (!rawUrl) return false;
  try {
    return new URL(rawUrl).protocol === "https:";
  } catch {
    return false;
  }
}

/**
 * Determines whether Auth.js cookies should set `Secure` and `__Secure-` / `__Host-`
 * cookie prefixes.
 *
 * Returns `true` when any configured app/auth URL uses HTTPS, or when
 * `NODE_ENV === "production"` without an explicit local-only `http://localhost`
 * override (used by local Docker / E2E Playwright runs).
 */
export function shouldUseSecureAuthCookies(
  env: Record<string, string | undefined> = process.env,
): boolean {
  if (
    isHttpsUrl(env.AUTH_URL) ||
    isHttpsUrl(env.NEXTAUTH_URL) ||
    isHttpsUrl(env.NEXT_PUBLIC_APP_URL)
  ) {
    return true;
  }

  if (env.NODE_ENV === "production") {
    const configuredUrl = firstNonEmptyUrl(env);
    return !isLocalHttpUrl(configuredUrl);
  }

  return false;
}

/**
 * Builds explicit Auth.js `cookies` options enforcing `HttpOnly`, `SameSite=Lax`,
 * `Path=/`, and `Secure` (when `useSecureCookies` is true).
 */
export function buildAuthCookiesConfig(useSecureCookies: boolean) {
  const prefix = useSecureCookies ? "__Secure-" : "";

  return {
    sessionToken: {
      name: `${prefix}authjs.session-token`,
      options: {
        ...AUTH_COOKIE_DEFAULTS,
        secure: useSecureCookies,
      },
    },
    callbackUrl: {
      name: `${prefix}authjs.callback-url`,
      options: {
        ...AUTH_COOKIE_DEFAULTS,
        secure: useSecureCookies,
      },
    },
    csrfToken: {
      name: `${useSecureCookies ? "__Host-" : ""}authjs.csrf-token`,
      options: {
        ...AUTH_COOKIE_DEFAULTS,
        secure: useSecureCookies,
      },
    },
    pkceCodeVerifier: {
      name: `${prefix}authjs.pkce.code_verifier`,
      options: {
        ...AUTH_COOKIE_DEFAULTS,
        secure: useSecureCookies,
        maxAge: OAUTH_EPHEMERAL_COOKIE_MAX_AGE_SECONDS,
      },
    },
    state: {
      name: `${prefix}authjs.state`,
      options: {
        ...AUTH_COOKIE_DEFAULTS,
        secure: useSecureCookies,
        maxAge: OAUTH_EPHEMERAL_COOKIE_MAX_AGE_SECONDS,
      },
    },
    nonce: {
      name: `${prefix}authjs.nonce`,
      options: {
        ...AUTH_COOKIE_DEFAULTS,
        secure: useSecureCookies,
      },
    },
  };
}

/**
 * Resolves `{ useSecureCookies, cookies }` for NextAuth configuration from env.
 */
export function buildAuthCookieConfigFromEnv(
  env: Record<string, string | undefined> = process.env,
) {
  const useSecureCookies = shouldUseSecureAuthCookies(env);
  return {
    useSecureCookies,
    cookies: buildAuthCookiesConfig(useSecureCookies),
  };
}
