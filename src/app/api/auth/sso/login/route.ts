import crypto from "node:crypto";
import zlib from "node:zlib";
import { NextRequest, NextResponse } from "next/server";
import { getOrganizationSsoConfig, resolveSsoAppOrigin } from "@/lib/auth/sso";

export const dynamic = "force-dynamic";

const SSO_STATE_COOKIE = "sf_sso_state";

function signStateCookie(payload: {
  state: string;
  nonce: string;
  org: string;
  callbackUrl: string;
}): string {
  const secret = process.env.AUTH_SECRET || process.env.NEXTAUTH_SECRET || "secureflow-sso-state";
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  return `${body}.${sig}`;
}

export async function GET(req: NextRequest) {
  const org = (req.nextUrl.searchParams.get("org") || "default").trim() || "default";
  const rawCallback = req.nextUrl.searchParams.get("callbackUrl") || "/dashboard";
  const callbackUrl = rawCallback.startsWith("/") ? rawCallback : "/dashboard";

  const config = await getOrganizationSsoConfig(org);
  if (!config || !config.enabled) {
    return NextResponse.json(
      { error: "SSO is not enabled for this organization." },
      { status: 403 },
    );
  }

  const origin = resolveSsoAppOrigin(req.nextUrl.origin);
  const redirectUri = `${origin}/api/auth/sso/callback`;
  const state = crypto.randomBytes(24).toString("base64url");
  const nonce = crypto.randomBytes(24).toString("base64url");

  let targetUrl: string;
  if (config.providerType === "oidc") {
    const baseAuthUrl = config.ssoUrl || `${config.issuer.replace(/\/+$/, "")}/v1/authorize`;
    const url = new URL(baseAuthUrl);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", config.clientId || "");
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", "openid profile email");
    url.searchParams.set("state", state);
    url.searchParams.set("nonce", nonce);
    targetUrl = url.toString();
  } else {
    if (!config.ssoUrl) {
      return NextResponse.json({ error: "SAML SSO URL is not configured." }, { status: 400 });
    }
    const reqId = `_${crypto.randomUUID().replace(/-/g, "")}`;
    const issueInstant = new Date().toISOString();
    const spEntityId = config.audience || config.clientId || origin;
    const authnRequestXml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="${reqId}" Version="2.0" IssueInstant="${issueInstant}" AssertionConsumerServiceURL="${redirectUri}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${spEntityId}</saml:Issuer></samlp:AuthnRequest>`;
    const deflated = zlib.deflateRawSync(Buffer.from(authnRequestXml, "utf8")).toString("base64");
    const url = new URL(config.ssoUrl);
    url.searchParams.set("SAMLRequest", deflated);
    url.searchParams.set("RelayState", JSON.stringify({ org, state, callbackUrl }));
    targetUrl = url.toString();
  }

  const res = NextResponse.redirect(targetUrl);
  res.cookies?.set?.(SSO_STATE_COOKIE, signStateCookie({ state, nonce, org, callbackUrl }), {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/api/auth/sso",
    maxAge: 600,
  });
  return res;
}
