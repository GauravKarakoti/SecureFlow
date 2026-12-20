import crypto from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { signIn } from "@/auth";
import {
  completeSsoLogin,
  createSsoLoginTicket,
  decryptSsoSecret,
  resolveSsoAppOrigin,
  verifyOidcIdToken,
  verifySamlAssertion,
  type JwkKey,
} from "@/lib/auth/sso";

export const dynamic = "force-dynamic";

const SSO_STATE_COOKIE = "sf_sso_state";

function verifyStateCookie(cookieValue: string | undefined): {
  state: string;
  nonce: string;
  org: string;
  callbackUrl: string;
} | null {
  if (!cookieValue || !cookieValue.includes(".")) return null;
  const [body, sig] = cookieValue.split(".");
  if (!body || !sig) return null;

  const secret = process.env.AUTH_SECRET || process.env.NEXTAUTH_SECRET || "secureflow-sso-state";
  const expectedSig = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  const sigBuf = Buffer.from(sig, "utf8");
  const expBuf = Buffer.from(expectedSig, "utf8");
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    return JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

export async function GET(req: NextRequest) {
  const code = req.nextUrl.searchParams.get("code") || "";
  const state = req.nextUrl.searchParams.get("state") || "";
  const idpError = req.nextUrl.searchParams.get("error");

  if (idpError) {
    return NextResponse.json({ error: `IdP error: ${idpError}` }, { status: 401 });
  }

  const statePayload = verifyStateCookie(req.cookies.get(SSO_STATE_COOKIE)?.value);
  const org = statePayload?.org || req.nextUrl.searchParams.get("org") || "default";
  if (!statePayload || !state || statePayload.state !== state || !code) {
    return NextResponse.json({ error: "Invalid or expired SSO state parameter." }, { status: 401 });
  }

  const row = await (prisma as any).organizationSsoConfig.findUnique({
    where: { organizationSlug: org },
  });

  if (!row || !row.enabled || row.providerType !== "oidc") {
    return NextResponse.json({ error: "OIDC SSO is not enabled." }, { status: 403 });
  }

  const origin = resolveSsoAppOrigin(req.nextUrl.origin);
  const redirectUri = `${origin}/api/auth/sso/callback`;
  const clientSecret = decryptSsoSecret(row.encryptedClientSecret);
  const tokenUrl = row.tokenUrl || `${String(row.issuer).replace(/\/+$/, "")}/v1/token`;

  const tokenRes = await fetch(tokenUrl, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: row.clientId || "",
      ...(clientSecret ? { client_secret: clientSecret } : {}),
    }),
  });

  if (!tokenRes.ok) {
    const verification = {
      ok: false,
      errorCode: "TOKEN_EXCHANGE_FAILED" as const,
      errorMessage: `OIDC token endpoint returned HTTP ${tokenRes.status}.`,
    };
    const outcome = await completeSsoLogin({ organizationSlug: org, verification });
    return NextResponse.json(
      {
        error: outcome.ok ? "Token exchange failed" : outcome.errorMessage,
        code: "TOKEN_EXCHANGE_FAILED",
      },
      { status: 401 },
    );
  }

  const tokenBody = (await tokenRes.json()) as { id_token?: string };
  if (!tokenBody.id_token) {
    const outcome = await completeSsoLogin({
      organizationSlug: org,
      verification: {
        ok: false,
        errorCode: "MISSING_SIGNATURE",
        errorMessage: "OIDC token response omitted id_token.",
      },
    });
    return NextResponse.json(
      { error: outcome.ok ? "Missing ID token" : outcome.errorMessage, code: "MISSING_SIGNATURE" },
      { status: 401 },
    );
  }

  let jwksKeys: JwkKey[] = [];
  if (row.jwksUri) {
    try {
      const jwksRes = await fetch(row.jwksUri, { headers: { Accept: "application/json" } });
      if (jwksRes.ok) {
        const jwksDoc = (await jwksRes.json()) as { keys?: JwkKey[] };
        if (Array.isArray(jwksDoc.keys)) jwksKeys = jwksDoc.keys;
      }
    } catch {
      // Verification will reject if signature cannot be checked
    }
  }

  const verification = verifyOidcIdToken({
    idToken: tokenBody.id_token,
    expectedIssuer: row.issuer,
    expectedAudience: row.audience || row.clientId || "",
    expectedNonce: statePayload.nonce,
    jwksKeys,
    clientSecret: clientSecret || undefined,
    groupClaimName: row.groupClaimName || "groups",
  });

  const outcome = await completeSsoLogin({ organizationSlug: org, verification });
  if (!outcome.ok) {
    return NextResponse.json(
      { error: outcome.errorMessage, code: outcome.errorCode },
      { status: 401 },
    );
  }

  const ticket = createSsoLoginTicket(outcome.user);
  const redirectTarget = await signIn("sso", {
    ticket,
    redirect: false,
    redirectTo: statePayload.callbackUrl || "/dashboard",
  });

  const responseUrl =
    typeof redirectTarget === "string" ? redirectTarget : statePayload.callbackUrl || "/dashboard";
  const res = NextResponse.redirect(new URL(responseUrl, origin));
  res.cookies?.delete?.(SSO_STATE_COOKIE);
  return res;
}

export async function POST(req: NextRequest) {
  let samlResponse = "";
  let relayStateRaw = "";
  let org = "default";
  let callbackUrl = "/dashboard";

  const contentType = req.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    const body = (await req.json().catch(() => ({}))) as {
      SAMLResponse?: string;
      RelayState?: string;
      org?: string;
    };
    samlResponse = body.SAMLResponse || "";
    relayStateRaw = body.RelayState || "";
    if (body.org) org = body.org;
  } else {
    const form = await req.formData().catch(() => null);
    samlResponse = form?.get("SAMLResponse")?.toString() || "";
    relayStateRaw = form?.get("RelayState")?.toString() || "";
    const formOrg = form?.get("org")?.toString();
    if (formOrg) org = formOrg;
  }

  if (relayStateRaw) {
    try {
      const parsed = JSON.parse(relayStateRaw) as { org?: string; callbackUrl?: string };
      if (parsed.org) org = parsed.org;
      if (parsed.callbackUrl && parsed.callbackUrl.startsWith("/")) {
        callbackUrl = parsed.callbackUrl;
      }
    } catch {
      if (relayStateRaw.startsWith("/")) callbackUrl = relayStateRaw;
    }
  }

  const row = await (prisma as any).organizationSsoConfig.findUnique({
    where: { organizationSlug: org },
  });

  if (!row || !row.enabled || row.providerType !== "saml") {
    return NextResponse.json({ error: "SAML SSO is not enabled." }, { status: 403 });
  }

  const origin = resolveSsoAppOrigin(req.nextUrl.origin);
  const expectedAudience = row.audience || row.clientId || origin;

  const verification = verifySamlAssertion({
    samlResponse,
    certificatePem: row.samlCertificatePem || "",
    expectedIssuer: row.issuer,
    expectedAudience,
    groupClaimName: row.groupClaimName || "groups",
  });

  const outcome = await completeSsoLogin({ organizationSlug: org, verification });
  if (!outcome.ok) {
    return NextResponse.json(
      { error: outcome.errorMessage, code: outcome.errorCode },
      { status: 401 },
    );
  }

  const ticket = createSsoLoginTicket(outcome.user);
  const redirectTarget = await signIn("sso", {
    ticket,
    redirect: false,
    redirectTo: callbackUrl,
  });

  const responseUrl = typeof redirectTarget === "string" ? redirectTarget : callbackUrl;
  const res = NextResponse.redirect(new URL(responseUrl, origin), 303);
  res.cookies?.delete?.(SSO_STATE_COOKIE);
  return res;
}
