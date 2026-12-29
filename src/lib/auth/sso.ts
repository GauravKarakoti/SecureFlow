/**
 * Enterprise SSO (SAML 2.0 & OIDC) Core Service (#2834)
 *
 * Provides per-organization SSO configuration (disabled by default), cryptographic
 * verification for SAML 2.0 assertions (XMLDSig) and OIDC ID tokens (JWKS/PEM RS256/ES256
 * or HS256), IdP group-to-dashboard role mapping, user provisioning, GitHub OAuth fallback
 * preservation, connection testing, and chained audit logging for successes and rejections.
 */

import crypto from "node:crypto";
import prisma from "@/lib/prisma";
import { writeChainedAuditLog } from "@/lib/audit/audit-chain";
import { sanitizeAuditMetadata } from "@/lib/audit/minimization";
import type { InstallationRole } from "@/lib/auth/permissions";
import { validateOutboundUrlSafety } from "@/lib/security/ssrf-guard";
import { validateOutboundWebhookUrl } from "@/lib/webhooks/outbound-security";
import { getLatestChangelogVersion } from "@/lib/changelog";
import {
  DEFAULT_OIDC_CLOCK_SKEW_SECONDS,
  DEFAULT_SAML_CLOCK_SKEW_MS,
  verifyOidcTokenTemporalClaims,
  verifySamlAssertionWindow,
} from "./sso-session-ceiling";

export type SsoProviderType = "oidc" | "saml";

export interface GroupRoleMapping {
  group: string;
  role: InstallationRole;
}

export interface OrganizationSsoConfigInput {
  organizationSlug?: string;
  enabled: boolean;
  providerType: SsoProviderType;
  displayName: string;
  issuer: string;
  ssoUrl?: string | null;
  tokenUrl?: string | null;
  jwksUri?: string | null;
  clientId?: string | null;
  clientSecret?: string | null;
  samlCertificatePem?: string | null;
  audience?: string | null;
  groupClaimName?: string;
  groupRoleMappings?: GroupRoleMapping[];
  defaultRole?: InstallationRole;
  allowGithubFallback?: boolean;
}

export interface OrganizationSsoConfigView {
  id?: string;
  organizationSlug: string;
  enabled: boolean;
  providerType: SsoProviderType;
  displayName: string;
  issuer: string;
  ssoUrl: string | null;
  tokenUrl: string | null;
  jwksUri: string | null;
  clientId: string | null;
  hasClientSecret: boolean;
  samlCertificatePem: string | null;
  audience: string | null;
  groupClaimName: string;
  groupRoleMappings: GroupRoleMapping[];
  defaultRole: InstallationRole;
  allowGithubFallback: boolean;
  lastTestedAt: Date | null;
  lastTestStatus: string | null;
  lastTestMessage: string | null;
  updatedAt?: Date | null;
}

export interface PublicSsoAvailability {
  enabled: boolean;
  organizationSlug: string;
  providerType: SsoProviderType;
  displayName: string;
  allowGithubFallback: boolean;
}

export type SsoErrorCode =
  | "SSO_DISABLED"
  | "INVALID_CONFIG"
  | "MISSING_SIGNATURE"
  | "INVALID_SIGNATURE"
  | "WRONG_AUDIENCE"
  | "WRONG_ISSUER"
  | "EXPIRED_ASSERTION"
  | "INVALID_NONCE"
  | "MISSING_SUBJECT"
  | "TOKEN_EXCHANGE_FAILED"
  | "XML_WRAPPING_DETECTED";

export interface VerifiedSsoIdentity {
  email: string;
  name: string | null;
  externalId: string;
  groups: string[];
  issuer: string;
  audience: string;
}

export interface SsoVerificationResult {
  ok: boolean;
  identity?: VerifiedSsoIdentity;
  errorCode?: SsoErrorCode;
  errorMessage?: string;
}

const ROLE_PRECEDENCE: Record<InstallationRole, number> = {
  OWNER: 5,
  ADMIN: 4,
  TRIAGER: 3,
  USER: 2,
  VIEWER: 1,
};

const VALID_ROLES = new Set<InstallationRole>(["OWNER", "ADMIN", "TRIAGER", "USER", "VIEWER"]);

export function normalizeInstallationRole(
  raw: unknown,
  fallback: InstallationRole = "VIEWER",
): InstallationRole {
  if (typeof raw !== "string") return fallback;
  const upper = raw.trim().toUpperCase() as InstallationRole;
  return VALID_ROLES.has(upper) ? upper : fallback;
}

/**
 * Resolves the highest-privilege dashboard role from IdP groups using configured mappings.
 */
export function resolveRoleFromIdpGroups(
  groups: readonly string[],
  mappings: readonly GroupRoleMapping[],
  defaultRole: InstallationRole = "VIEWER",
): { role: InstallationRole; matchedGroups: string[] } {
  const normalizedGroups = new Map<string, string>();
  for (const g of groups) {
    const trimmed = String(g || "").trim();
    if (trimmed) {
      normalizedGroups.set(trimmed.toLowerCase(), trimmed);
    }
  }

  let bestRole: InstallationRole | null = null;
  const matchedGroups: string[] = [];

  for (const mapping of mappings) {
    const pattern = String(mapping?.group || "")
      .trim()
      .toLowerCase();
    if (!pattern) continue;
    const matched = normalizedGroups.get(pattern);
    if (!matched) continue;

    matchedGroups.push(matched);
    const mappedRole = normalizeInstallationRole(mapping.role, defaultRole);
    if (!bestRole || ROLE_PRECEDENCE[mappedRole] > ROLE_PRECEDENCE[bestRole]) {
      bestRole = mappedRole;
    }
  }

  return {
    role: bestRole ?? normalizeInstallationRole(defaultRole, "VIEWER"),
    matchedGroups,
  };
}

// --- AES-256-GCM Secret Encryption at Rest ---

const CIPHER_ALGO = "aes-256-gcm";
const ENC_PREFIX = "enc:v1:aes-256-gcm:";

function getSsoEncryptionKey(): Buffer {
  const secret =
    process.env.ENCRYPTION_KEY ||
    process.env.AUTH_SECRET ||
    process.env.NEXTAUTH_SECRET ||
    "secureflow-sso-encryption-key";
  return crypto.createHash("sha256").update(secret, "utf8").digest();
}

export function encryptSsoSecret(plaintext: string): string {
  if (!plaintext) return "";
  const key = getSsoEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(CIPHER_ALGO, key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENC_PREFIX}${iv.toString("base64")}:${tag.toString("base64")}:${ciphertext.toString("base64")}`;
}

export function decryptSsoSecret(stored: string | null | undefined): string {
  if (!stored || typeof stored !== "string") return "";
  if (!stored.startsWith(ENC_PREFIX)) return stored;
  try {
    const payload = stored.slice(ENC_PREFIX.length);
    const [ivB64, tagB64, cipherB64] = payload.split(":");
    if (!ivB64 || !tagB64 || !cipherB64) return "";
    const key = getSsoEncryptionKey();
    const decipher = crypto.createDecipheriv(CIPHER_ALGO, key, Buffer.from(ivB64, "base64"));
    decipher.setAuthTag(Buffer.from(tagB64, "base64"));
    return Buffer.concat([
      decipher.update(Buffer.from(cipherB64, "base64")),
      decipher.final(),
    ]).toString("utf8");
  } catch {
    return "";
  }
}

export function assertValidIdpUrl(rawUrl: string, label: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid ${label} URL.`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`${label} must use HTTPS.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not embed credentials.`);
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host.startsWith("169.254.") ||
    host.startsWith("10.") ||
    /^172\.(?:1[6-9]|2\d|3[01])\./.test(host) ||
    host.startsWith("192.168.")
  ) {
    throw new Error(`${label} host "${host}" is not permitted.`);
  }
  const safety = validateOutboundUrlSafety(parsed.toString());
  if (!safety.safe) {
    throw new Error(safety.message || `${label} host "${host}" is not permitted.`);
  }
  return parsed;
}

export function resolveSsoAppOrigin(fallbackOrigin: string): string {
  const configured = (process.env.NEXT_PUBLIC_APP_URL || process.env.NEXTAUTH_URL || "").trim();
  if (configured) {
    try {
      return new URL(configured).origin;
    } catch {
      // Fallback to request origin
    }
  }
  return fallbackOrigin;
}

// --- Audit Logging ---

export async function recordSsoAuditEvent(params: {
  userId?: string | null;
  action:
    "sso.login.success" | "sso.login.rejected" | "sso.config.updated" | "sso.connection.tested";
  resource: string;
  decision: "ALLOW" | "DENY";
  metadata?: Record<string, unknown>;
}): Promise<void> {
  try {
    if (typeof (prisma as any)?.auditLog?.findFirst !== "function") {
      return;
    }
    const sanitized = sanitizeAuditMetadata(params.metadata ?? {}) as Record<string, unknown>;
    await writeChainedAuditLog(prisma, {
      userId: params.userId ?? null,
      action: params.action,
      resource: params.resource,
      decision: params.decision,
      metadata: sanitized,
    });
  } catch {
    // Audit write is best-effort if DB mock omits auditLog
  }
}

// --- SAML 2.0 Assertion Verification (XMLDSig) ---

const XML_ENTITY_MAP: Record<string, string> = {
  "&lt;": "<",
  "&gt;": ">",
  "&amp;": "&",
  "&quot;": '"',
  "&apos;": "'",
};

function decodeXmlEntities(value: string): string {
  return value.replace(/&(lt|gt|amp|quot|apos);/g, (entity) => XML_ENTITY_MAP[entity] ?? entity);
}

function extractSingleTagText(xml: string, localName: string): string | null {
  const re = new RegExp(
    `<(?:[A-Za-z0-9_-]+:)?${localName}\\b[^>]*>([\\s\\S]*?)<\\/(?:[A-Za-z0-9_-]+:)?${localName}>`,
    "i",
  );
  const match = re.exec(xml);
  return match ? decodeXmlEntities(match[1]!.trim()) : null;
}

function extractTagElement(
  xml: string,
  localName: string,
): { full: string; start: number; end: number } | null {
  const re = new RegExp(
    `<(?:[A-Za-z0-9_-]+:)?${localName}\\b[^>]*>[\\s\\S]*?<\\/(?:[A-Za-z0-9_-]+:)?${localName}>`,
    "i",
  );
  const match = re.exec(xml);
  if (!match) return null;
  return {
    full: match[0],
    start: match.index,
    end: match.index + match[0].length,
  };
}

function countElements(xml: string, localName: string): number {
  const re = new RegExp(`<(?:[A-Za-z0-9_-]+:)?${localName}\\b[^>]*>`, "gi");
  return (xml.match(re) ?? []).length;
}

function stripEnvelopedSignature(xml: string): string {
  return xml.replace(
    /<(?:[A-Za-z0-9_-]+:)?Signature\b[^>]*>[\s\S]*?<\/(?:[A-Za-z0-9_-]+:)?Signature>/i,
    "",
  );
}

function extractSamlAttributes(
  assertionXml: string,
  groupClaimName: string,
): { email: string | null; name: string | null; groups: string[] } {
  const attrRegex =
    /<(?:[A-Za-z0-9_-]+:)?Attribute\b[^>]*\bName=["']([^"']+)["'][^>]*>([\s\S]*?)<\/(?:[A-Za-z0-9_-]+:)?Attribute>/gi;
  const valRegex =
    /<(?:[A-Za-z0-9_-]+:)?AttributeValue\b[^>]*>([\s\S]*?)<\/(?:[A-Za-z0-9_-]+:)?AttributeValue>/gi;

  let email: string | null = null;
  let name: string | null = null;
  const groups: string[] = [];

  let attrMatch: RegExpExecArray | null;
  while ((attrMatch = attrRegex.exec(assertionXml)) !== null) {
    const attrName = attrMatch[1]!.trim();
    const body = attrMatch[2]!;
    const values: string[] = [];
    let valMatch: RegExpExecArray | null;
    valRegex.lastIndex = 0;
    while ((valMatch = valRegex.exec(body)) !== null) {
      const text = decodeXmlEntities(valMatch[1]!.trim());
      if (text) values.push(text);
    }

    const lower = attrName.toLowerCase();
    if (
      lower === groupClaimName.toLowerCase() ||
      lower === "groups" ||
      lower === "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups" ||
      lower === "http://schemas.xmlsoap.org/claims/group"
    ) {
      groups.push(...values);
    } else if (
      lower === "email" ||
      lower === "mail" ||
      lower === "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
    ) {
      if (!email && values[0]) email = values[0];
    } else if (
      lower === "name" ||
      lower === "displayname" ||
      lower === "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"
    ) {
      if (!name && values[0]) name = values[0];
    }
  }

  return { email, name, groups };
}

function getAlgorithmDetails(algUri: string): {
  digest: "sha256" | "sha1";
  verify: "RSA-SHA256" | "RSA-SHA1" | "sha256";
} {
  const lower = algUri.toLowerCase();
  if (lower.includes("sha1")) {
    return { digest: "sha1", verify: "RSA-SHA1" };
  }
  if (lower.includes("ecdsa-sha256")) {
    return { digest: "sha256", verify: "sha256" };
  }
  return { digest: "sha256", verify: "RSA-SHA256" };
}

/**
 * Verifies a base64 or raw XML SAML 2.0 Response/Assertion against configured IdP settings.
 * Enforces XMLDSig digest + signature verification, single-assertion XSW defense,
 * issuer check, audience restriction check, and time window validity.
 */
export function verifySamlAssertion(params: {
  samlResponse: string;
  certificatePem: string;
  expectedIssuer: string;
  expectedAudience: string;
  groupClaimName?: string;
  now?: Date;
}): SsoVerificationResult {
  let xml = params.samlResponse.trim();
  if (!xml.startsWith("<")) {
    try {
      xml = Buffer.from(xml, "base64").toString("utf8");
    } catch {
      return {
        ok: false,
        errorCode: "INVALID_SIGNATURE",
        errorMessage: "Malformed SAMLResponse encoding.",
      };
    }
  }

  // Anti-XML Signature Wrapping: enforce exactly one Assertion element
  const assertionCount = countElements(xml, "Assertion");
  if (assertionCount !== 1) {
    return {
      ok: false,
      errorCode: assertionCount > 1 ? "XML_WRAPPING_DETECTED" : "MISSING_SUBJECT",
      errorMessage:
        assertionCount > 1
          ? "Rejected SAML response with multiple Assertion elements (possible XML signature wrapping)."
          : "SAML response is missing an Assertion element.",
    };
  }

  const assertionEl = extractTagElement(xml, "Assertion");
  if (!assertionEl) {
    return { ok: false, errorCode: "MISSING_SUBJECT", errorMessage: "Missing Assertion element." };
  }

  const signatureEl = extractTagElement(xml, "Signature");
  if (!signatureEl) {
    return {
      ok: false,
      errorCode: "MISSING_SIGNATURE",
      errorMessage: "SAML assertion does not contain a digital signature.",
    };
  }

  const signedInfoEl = extractTagElement(signatureEl.full, "SignedInfo");
  const signatureValueB64 = extractSingleTagText(signatureEl.full, "SignatureValue");
  const digestValueB64 = extractSingleTagText(signatureEl.full, "DigestValue");

  if (!signedInfoEl || !signatureValueB64 || !digestValueB64) {
    return {
      ok: false,
      errorCode: "MISSING_SIGNATURE",
      errorMessage: "SAML signature block is missing SignedInfo, DigestValue, or SignatureValue.",
    };
  }

  const sigAlgMatch = /SignatureMethod[^>]*Algorithm=["']([^"']+)["']/i.exec(signedInfoEl.full);
  const digestAlgMatch = /DigestMethod[^>]*Algorithm=["']([^"']+)["']/i.exec(signedInfoEl.full);
  const sigAlg = getAlgorithmDetails(sigAlgMatch?.[1] || "rsa-sha256");
  const digestAlg = getAlgorithmDetails(digestAlgMatch?.[1] || "sha256");

  // Resolve Reference target (#ID or whole Response/Assertion)
  const refMatch = /Reference[^>]*URI=["']#?([^"']*)["']/i.exec(signedInfoEl.full);
  const refUri = refMatch?.[1] || "";

  let targetXml: string | null = null;
  const assertionIdMatch = /\bID=["']([^"']+)["']/i.exec(assertionEl.full);
  const responseEl = extractTagElement(xml, "Response");
  const responseIdMatch = responseEl ? /\bID=["']([^"']+)["']/i.exec(responseEl.full) : null;

  if (!refUri) {
    targetXml = responseEl
      ? stripEnvelopedSignature(responseEl.full)
      : stripEnvelopedSignature(assertionEl.full);
  } else if (assertionIdMatch?.[1] === refUri) {
    targetXml = stripEnvelopedSignature(assertionEl.full);
  } else if (responseIdMatch?.[1] === refUri && responseEl) {
    targetXml = stripEnvelopedSignature(responseEl.full);
  }

  if (!targetXml) {
    return {
      ok: false,
      errorCode: "INVALID_SIGNATURE",
      errorMessage: "SAML signature Reference URI does not match the signed Assertion or Response.",
    };
  }

  // Verify DigestValue
  const cleanExpectedDigest = digestValueB64.replace(/\s+/g, "");
  const computedDigest = crypto
    .createHash(digestAlg.digest)
    .update(targetXml, "utf8")
    .digest("base64");
  const computedNormalizedDigest = crypto
    .createHash(digestAlg.digest)
    .update(targetXml.replace(/>\s+</g, "><").trim(), "utf8")
    .digest("base64");

  if (computedDigest !== cleanExpectedDigest && computedNormalizedDigest !== cleanExpectedDigest) {
    return {
      ok: false,
      errorCode: "INVALID_SIGNATURE",
      errorMessage: "SAML assertion digest mismatch (assertion was tampered or corrupted).",
    };
  }

  // Verify cryptographic SignatureValue against X.509 certificate
  const sigBytes = Buffer.from(signatureValueB64.replace(/\s+/g, ""), "base64");
  let sigValid = false;
  try {
    const candidates = [
      signedInfoEl.full,
      signedInfoEl.full.replace(/^<((?:[A-Za-z0-9_-]+:)?SignedInfo)\b([^>]*)>/, (_m, tag, attrs) =>
        attrs.includes("xmlns")
          ? `<${tag}${attrs}>`
          : `<${tag} xmlns="http://www.w3.org/2000/09/xmldsig#"${attrs}>`,
      ),
    ];

    for (const candidate of candidates) {
      const verifier = crypto.createVerify(sigAlg.verify);
      verifier.update(candidate, "utf8");
      if (verifier.verify(params.certificatePem, sigBytes)) {
        sigValid = true;
        break;
      }
    }
  } catch {
    sigValid = false;
  }

  if (!sigValid) {
    return {
      ok: false,
      errorCode: "INVALID_SIGNATURE",
      errorMessage: "SAML assertion signature verification failed.",
    };
  }

  // Validate Issuer
  const issuer =
    extractSingleTagText(assertionEl.full, "Issuer") || extractSingleTagText(xml, "Issuer") || "";
  if (!issuer || issuer !== params.expectedIssuer.trim()) {
    return {
      ok: false,
      errorCode: "WRONG_ISSUER",
      errorMessage: `SAML issuer "${issuer || "missing"}" does not match expected issuer.`,
    };
  }

  // Validate Audience
  const audience = extractSingleTagText(assertionEl.full, "Audience") || "";
  if (!audience || audience !== params.expectedAudience.trim()) {
    return {
      ok: false,
      errorCode: "WRONG_AUDIENCE",
      errorMessage: `SAML audience "${audience || "missing"}" does not match expected audience "${params.expectedAudience}".`,
    };
  }

  // Validate Conditions NotBefore / NotOnOrAfter (with bounded clock skew tolerance)
  const conditionsMatch = /<(?:[A-Za-z0-9_-]+:)?Conditions\b([^>]*)>/i.exec(assertionEl.full);
  const nowMs = (params.now ?? new Date()).getTime();
  if (conditionsMatch) {
    const attrs = conditionsMatch[1]!;
    const nbMatch = /\bNotBefore=["']([^"']+)["']/i.exec(attrs);
    const noaMatch = /\bNotOnOrAfter=["']([^"']+)["']/i.exec(attrs);
    const windowCheck = verifySamlAssertionWindow({
      notBeforeRaw: nbMatch?.[1] ?? null,
      notOnOrAfterRaw: noaMatch?.[1] ?? null,
      nowMs,
      maxSkewMs: DEFAULT_SAML_CLOCK_SKEW_MS,
    });
    if (!windowCheck.valid) {
      return {
        ok: false,
        errorCode: "EXPIRED_ASSERTION",
        errorMessage: windowCheck.message ?? "SAML assertion timing check failed.",
      };
    }
  }

  const nameId = extractSingleTagText(assertionEl.full, "NameID") || "";
  const attrs = extractSamlAttributes(assertionEl.full, params.groupClaimName || "groups");
  const email = (attrs.email || (nameId.includes("@") ? nameId : "")).trim().toLowerCase();
  if (!email) {
    return {
      ok: false,
      errorCode: "MISSING_SUBJECT",
      errorMessage: "SAML assertion did not include a user email or NameID email.",
    };
  }

  return {
    ok: true,
    identity: {
      email,
      name: attrs.name,
      externalId: nameId || email,
      groups: attrs.groups,
      issuer,
      audience,
    },
  };
}

// --- OIDC ID Token Verification ---

export interface JwkKey {
  kid?: string;
  kty: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
}

function decodeBase64UrlJson<T = Record<string, unknown>>(segment: string): T | null {
  try {
    const json = Buffer.from(segment, "base64url").toString("utf8");
    return JSON.parse(json) as T;
  } catch {
    return null;
  }
}

/**
 * Verifies an OIDC ID Token JWT (`RS256`, `ES256`, or `HS256`) and checks issuer,
 * audience, expiry, and optional nonce claims.
 */
export function verifyOidcIdToken(params: {
  idToken: string;
  expectedIssuer: string;
  expectedAudience: string;
  expectedNonce?: string;
  jwksKeys?: readonly JwkKey[];
  publicKeyPem?: string;
  clientSecret?: string;
  groupClaimName?: string;
  nowSeconds?: number;
}): SsoVerificationResult {
  const parts = params.idToken.trim().split(".");
  if (parts.length !== 3) {
    return {
      ok: false,
      errorCode: "INVALID_SIGNATURE",
      errorMessage: "Malformed OIDC ID token.",
    };
  }

  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  const header = decodeBase64UrlJson<{ alg?: string; kid?: string }>(headerB64);
  const payload = decodeBase64UrlJson<Record<string, unknown>>(payloadB64);

  if (!header || !payload) {
    return {
      ok: false,
      errorCode: "INVALID_SIGNATURE",
      errorMessage: "Unable to parse OIDC ID token header or claims.",
    };
  }

  const alg = String(header.alg || "").toUpperCase();
  if (!alg || alg === "NONE" || !sigB64) {
    return {
      ok: false,
      errorCode: "INVALID_SIGNATURE",
      errorMessage: "OIDC ID token uses an unsupported or missing signature algorithm.",
    };
  }

  const signingInput = `${headerB64}.${payloadB64}`;
  const sigBytes = Buffer.from(sigB64, "base64url");
  let sigValid = false;

  if (alg === "HS256") {
    if (!params.clientSecret) {
      return {
        ok: false,
        errorCode: "INVALID_SIGNATURE",
        errorMessage: "HS256 ID token received without a configured OIDC client secret.",
      };
    }
    const expectedSig = crypto
      .createHmac("sha256", params.clientSecret)
      .update(signingInput, "utf8")
      .digest();
    sigValid =
      sigBytes.length === expectedSig.length && crypto.timingSafeEqual(sigBytes, expectedSig);
  } else if (alg === "RS256" || alg === "RS384" || alg === "RS512" || alg === "ES256") {
    const digestAlg = alg === "RS384" ? "sha384" : alg === "RS512" ? "sha512" : "sha256";
    const keyCandidates: crypto.KeyObject[] = [];

    if (params.publicKeyPem) {
      try {
        keyCandidates.push(crypto.createPublicKey(params.publicKeyPem));
      } catch {
        // Ignore invalid PEM
      }
    }

    if (Array.isArray(params.jwksKeys)) {
      const matching = header.kid
        ? params.jwksKeys.filter((k) => !k.kid || k.kid === header.kid)
        : params.jwksKeys;
      for (const jwk of matching) {
        try {
          keyCandidates.push(crypto.createPublicKey({ key: jwk as any, format: "jwk" }));
        } catch {
          // Skip unparseable JWK
        }
      }
    }

    for (const keyObj of keyCandidates) {
      try {
        const verified =
          alg === "ES256"
            ? crypto.verify(
                digestAlg,
                Buffer.from(signingInput, "utf8"),
                { key: keyObj, dsaEncoding: "ieee-p1363" },
                sigBytes,
              )
            : crypto.verify(digestAlg, Buffer.from(signingInput, "utf8"), keyObj, sigBytes);
        if (verified) {
          sigValid = true;
          break;
        }
      } catch {
        // Try next key
      }
    }
  }

  if (!sigValid) {
    return {
      ok: false,
      errorCode: "INVALID_SIGNATURE",
      errorMessage: "OIDC ID token signature verification failed.",
    };
  }

  const iss = typeof payload.iss === "string" ? payload.iss.trim() : "";
  if (!iss || iss !== params.expectedIssuer.trim()) {
    return {
      ok: false,
      errorCode: "WRONG_ISSUER",
      errorMessage: `OIDC issuer "${iss || "missing"}" does not match expected issuer.`,
    };
  }

  const expectedAud = params.expectedAudience.trim();
  const rawAud = payload.aud;
  const audList = Array.isArray(rawAud)
    ? rawAud.map((v) => String(v).trim())
    : typeof rawAud === "string"
      ? [rawAud.trim()]
      : [];

  if (!audList.includes(expectedAud)) {
    return {
      ok: false,
      errorCode: "WRONG_AUDIENCE",
      errorMessage: `OIDC audience "${audList.join(",") || "missing"}" does not match expected client ID "${expectedAud}".`,
    };
  }

  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const temporalCheck = verifyOidcTokenTemporalClaims({
    exp: payload.exp,
    nbf: payload.nbf,
    iat: payload.iat,
    nowSeconds: nowSec,
    maxSkewSeconds: DEFAULT_OIDC_CLOCK_SKEW_SECONDS,
  });
  if (!temporalCheck.valid) {
    return {
      ok: false,
      errorCode: "EXPIRED_ASSERTION",
      errorMessage: temporalCheck.message ?? "OIDC ID token timing check failed.",
    };
  }

  if (params.expectedNonce && payload.nonce !== params.expectedNonce) {
    return {
      ok: false,
      errorCode: "INVALID_NONCE",
      errorMessage: "OIDC ID token nonce mismatch.",
    };
  }

  const email =
    typeof payload.email === "string"
      ? payload.email.trim().toLowerCase()
      : typeof payload.preferred_username === "string" && payload.preferred_username.includes("@")
        ? payload.preferred_username.trim().toLowerCase()
        : "";
  if (!email) {
    return {
      ok: false,
      errorCode: "MISSING_SUBJECT",
      errorMessage: "OIDC ID token does not include an email claim.",
    };
  }

  const groupClaim = params.groupClaimName || "groups";
  const rawGroups = payload[groupClaim];
  const groups = Array.isArray(rawGroups)
    ? rawGroups.map((g) => String(g).trim()).filter(Boolean)
    : typeof rawGroups === "string"
      ? rawGroups
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : [];

  return {
    ok: true,
    identity: {
      email,
      name: typeof payload.name === "string" ? payload.name : null,
      externalId: typeof payload.sub === "string" ? payload.sub : email,
      groups,
      issuer: iss,
      audience: expectedAud,
    },
  };
}

// --- Database Config CRUD & Public Availability ---

function toConfigView(row: any): OrganizationSsoConfigView {
  let mappings: GroupRoleMapping[] = [];
  if (Array.isArray(row.groupRoleMappings)) {
    mappings = row.groupRoleMappings
      .filter((m: any) => m && typeof m.group === "string")
      .map((m: any) => ({
        group: m.group.trim(),
        role: normalizeInstallationRole(m.role, "VIEWER"),
      }));
  }

  return {
    id: row.id,
    organizationSlug: row.organizationSlug || "default",
    enabled: row.enabled === true,
    providerType: row.providerType === "saml" ? "saml" : "oidc",
    displayName: row.displayName || "Corporate SSO",
    issuer: row.issuer || "",
    ssoUrl: row.ssoUrl ?? null,
    tokenUrl: row.tokenUrl ?? null,
    jwksUri: row.jwksUri ?? null,
    clientId: row.clientId ?? null,
    hasClientSecret: Boolean(row.encryptedClientSecret),
    samlCertificatePem: row.samlCertificatePem ?? null,
    audience: row.audience ?? null,
    groupClaimName: row.groupClaimName || "groups",
    groupRoleMappings: mappings,
    defaultRole: normalizeInstallationRole(row.defaultRole, "VIEWER"),
    allowGithubFallback: row.allowGithubFallback !== false,
    lastTestedAt: row.lastTestedAt ?? null,
    lastTestStatus: row.lastTestStatus ?? null,
    lastTestMessage: row.lastTestMessage ?? null,
    updatedAt: row.updatedAt ?? null,
  };
}

export async function getOrganizationSsoConfig(
  organizationSlug = "default",
): Promise<OrganizationSsoConfigView | null> {
  const model = (prisma as any)?.organizationSsoConfig;
  if (!model || typeof model.findUnique !== "function") {
    return null;
  }
  const row = await model.findUnique({ where: { organizationSlug } });
  return row ? toConfigView(row) : null;
}

export async function getPublicSsoAvailability(
  organizationSlug = "default",
): Promise<PublicSsoAvailability> {
  try {
    const cfg = await getOrganizationSsoConfig(organizationSlug);
    if (!cfg || !cfg.enabled) {
      return {
        enabled: false,
        organizationSlug,
        providerType: cfg?.providerType ?? "oidc",
        displayName: cfg?.displayName ?? "Corporate SSO",
        allowGithubFallback: true,
      };
    }
    return {
      enabled: true,
      organizationSlug: cfg.organizationSlug,
      providerType: cfg.providerType,
      displayName: cfg.displayName,
      allowGithubFallback: cfg.allowGithubFallback,
    };
  } catch {
    return {
      enabled: false,
      organizationSlug,
      providerType: "oidc",
      displayName: "Corporate SSO",
      allowGithubFallback: true,
    };
  }
}

export async function upsertOrganizationSsoConfig(
  input: OrganizationSsoConfigInput,
  updatedByUserId: string,
): Promise<OrganizationSsoConfigView> {
  const organizationSlug = (input.organizationSlug || "default").trim() || "default";
  const providerType: SsoProviderType = input.providerType === "saml" ? "saml" : "oidc";
  const issuer = input.issuer.trim();
  if (!issuer) {
    throw new Error("Identity provider Issuer is required.");
  }

  if (providerType === "oidc") {
    assertValidIdpUrl(issuer, "OIDC Issuer");
    if (input.ssoUrl?.trim()) assertValidIdpUrl(input.ssoUrl, "Authorization URL");
    if (input.tokenUrl?.trim()) assertValidIdpUrl(input.tokenUrl, "Token URL");
    if (input.jwksUri?.trim()) assertValidIdpUrl(input.jwksUri, "JWKS URI");
    if (input.enabled && !input.clientId?.trim()) {
      throw new Error("OIDC Client ID is required when SSO is enabled.");
    }
  } else {
    if (input.ssoUrl?.trim()) assertValidIdpUrl(input.ssoUrl, "SAML SSO URL");
    if (input.enabled && !input.samlCertificatePem?.trim()) {
      throw new Error("SAML IdP X.509 Certificate (PEM) is required when SSO is enabled.");
    }
    if (input.samlCertificatePem?.trim()) {
      try {
        new crypto.X509Certificate(input.samlCertificatePem.trim());
      } catch {
        throw new Error("Invalid X.509 PEM certificate for SAML.");
      }
    }
  }

  const normalizedMappings: GroupRoleMapping[] = (input.groupRoleMappings ?? [])
    .filter((m) => m && typeof m.group === "string" && m.group.trim().length > 0)
    .map((m) => ({
      group: m.group.trim(),
      role: normalizeInstallationRole(m.role, "VIEWER"),
    }));

  const existing = await (prisma as any).organizationSsoConfig.findUnique({
    where: { organizationSlug },
    select: { encryptedClientSecret: true },
  });

  const encryptedClientSecret =
    input.clientSecret && input.clientSecret.trim()
      ? encryptSsoSecret(input.clientSecret.trim())
      : (existing?.encryptedClientSecret ?? null);

  const saved = await (prisma as any).organizationSsoConfig.upsert({
    where: { organizationSlug },
    create: {
      organizationSlug,
      enabled: input.enabled,
      providerType,
      displayName: input.displayName.trim() || "Corporate SSO",
      issuer,
      ssoUrl: input.ssoUrl?.trim() || null,
      tokenUrl: input.tokenUrl?.trim() || null,
      jwksUri: input.jwksUri?.trim() || null,
      clientId: input.clientId?.trim() || null,
      encryptedClientSecret,
      samlCertificatePem: input.samlCertificatePem?.trim() || null,
      audience: input.audience?.trim() || null,
      groupClaimName: input.groupClaimName?.trim() || "groups",
      groupRoleMappings: normalizedMappings,
      defaultRole: normalizeInstallationRole(input.defaultRole, "VIEWER"),
      allowGithubFallback: input.allowGithubFallback !== false,
      updatedBy: updatedByUserId,
    },
    update: {
      enabled: input.enabled,
      providerType,
      displayName: input.displayName.trim() || "Corporate SSO",
      issuer,
      ssoUrl: input.ssoUrl?.trim() || null,
      tokenUrl: input.tokenUrl?.trim() || null,
      jwksUri: input.jwksUri?.trim() || null,
      clientId: input.clientId?.trim() || null,
      encryptedClientSecret,
      samlCertificatePem: input.samlCertificatePem?.trim() || null,
      audience: input.audience?.trim() || null,
      groupClaimName: input.groupClaimName?.trim() || "groups",
      groupRoleMappings: normalizedMappings,
      defaultRole: normalizeInstallationRole(input.defaultRole, "VIEWER"),
      allowGithubFallback: input.allowGithubFallback !== false,
      updatedBy: updatedByUserId,
    },
  });

  await recordSsoAuditEvent({
    userId: updatedByUserId,
    action: "sso.config.updated",
    resource: organizationSlug,
    decision: "ALLOW",
    metadata: {
      providerType,
      enabled: input.enabled,
      displayName: saved.displayName,
      mappingCount: normalizedMappings.length,
    },
  });

  return toConfigView(saved);
}

// --- Connection Testing ---

export interface SsoConnectionTestResult {
  ok: boolean;
  message: string;
  details?: Record<string, unknown>;
}

export async function testSsoConnection(
  input: OrganizationSsoConfigInput,
  actorUserId?: string,
): Promise<SsoConnectionTestResult> {
  const organizationSlug = (input.organizationSlug || "default").trim() || "default";
  const providerType: SsoProviderType = input.providerType === "saml" ? "saml" : "oidc";

  let result: SsoConnectionTestResult;

  try {
    if (providerType === "oidc") {
      const issuerUrl = assertValidIdpUrl(input.issuer, "OIDC Issuer");
      const discoveryUrl = `${issuerUrl.origin}${issuerUrl.pathname.replace(/\/+$/, "")}/.well-known/openid-configuration`;
      const ssrfCheck = await validateOutboundWebhookUrl(discoveryUrl, {
        resolveDns: process.env.NODE_ENV !== "test",
      });
      if (!ssrfCheck.ok) {
        result = {
          ok: false,
          message: ssrfCheck.error || "OIDC discovery URL failed SSRF validation.",
        };
      } else {
        const res = await fetch(discoveryUrl, {
          method: "GET",
          headers: { Accept: "application/json" },
          redirect: "error",
          signal: AbortSignal.timeout(6000),
        });
        if (!res.ok) {
          result = {
            ok: false,
            message: `OIDC discovery endpoint returned HTTP ${res.status}.`,
          };
        } else {
          const discovery = (await res.json()) as Record<string, unknown>;
          if (!discovery.authorization_endpoint || !discovery.jwks_uri) {
            result = {
              ok: false,
              message: "OIDC discovery document is missing authorization_endpoint or jwks_uri.",
            };
          } else {
            result = {
              ok: true,
              message: `Verified OIDC discovery for ${String(discovery.issuer || input.issuer)}.`,
              details: {
                issuer: discovery.issuer,
                authorizationEndpoint: discovery.authorization_endpoint,
                jwksUri: discovery.jwks_uri,
              },
            };
          }
        }
      }
    } else {
      assertValidIdpUrl(input.ssoUrl || "", "SAML SSO URL");
      const pem = input.samlCertificatePem?.trim() || "";
      if (!pem) {
        result = { ok: false, message: "SAML X.509 certificate PEM is required." };
      } else {
        const cert = new crypto.X509Certificate(pem);
        const validToMs = Date.parse(cert.validTo);
        if (Number.isFinite(validToMs) && validToMs < Date.now()) {
          result = { ok: false, message: `SAML certificate expired on ${cert.validTo}.` };
        } else {
          result = {
            ok: true,
            message: `Verified SAML certificate (${cert.subject}) valid until ${cert.validTo}.`,
            details: { subject: cert.subject, validTo: cert.validTo },
          };
        }
      }
    }
  } catch (err: unknown) {
    result = {
      ok: false,
      message: err instanceof Error ? err.message : "Failed to test SSO connection.",
    };
  }

  // Persist test status if config row exists
  try {
    const model = (prisma as any)?.organizationSsoConfig;
    if (model && typeof model.updateMany === "function") {
      await model.updateMany({
        where: { organizationSlug },
        data: {
          lastTestedAt: new Date(),
          lastTestStatus: result.ok ? "ok" : "error",
          lastTestMessage: result.message,
        },
      });
    }
  } catch {
    // Non-fatal
  }

  await recordSsoAuditEvent({
    userId: actorUserId ?? null,
    action: "sso.connection.tested",
    resource: organizationSlug,
    decision: result.ok ? "ALLOW" : "DENY",
    metadata: { providerType, ok: result.ok, message: result.message },
  });

  return result;
}

/**
 * Tests the persisted SSO configuration stored for an organization rather than
 * fetching unpersisted URLs supplied directly in an HTTP request body.
 */
export async function testSavedSsoConnection(
  organizationSlug = "default",
  actorUserId?: string,
): Promise<SsoConnectionTestResult> {
  const slug = organizationSlug.trim() || "default";
  const saved = await getOrganizationSsoConfig(slug);
  if (!saved) {
    return {
      ok: false,
      message: "Save SSO configuration before testing the IdP connection.",
    };
  }
  return testSsoConnection(
    {
      organizationSlug: saved.organizationSlug,
      enabled: saved.enabled,
      providerType: saved.providerType,
      displayName: saved.displayName,
      issuer: saved.issuer,
      ssoUrl: saved.ssoUrl,
      tokenUrl: saved.tokenUrl,
      jwksUri: saved.jwksUri,
      clientId: saved.clientId,
      samlCertificatePem: saved.samlCertificatePem,
      audience: saved.audience,
      groupClaimName: saved.groupClaimName,
      groupRoleMappings: saved.groupRoleMappings,
      defaultRole: saved.defaultRole,
      allowGithubFallback: saved.allowGithubFallback,
    },
    actorUserId,
  );
}

// --- User Provisioning & Role Sync ---

export async function syncSsoUserRole(userId: string, role: InstallationRole): Promise<void> {
  if (role === "OWNER" || role === "ADMIN" || role === "VIEWER") {
    await prisma.organizationMember.upsert({
      where: { userId },
      create: { userId, role },
      update: { role },
    });
  } else {
    // Remove OrganizationMember row if switching to TRIAGER/USER so organizationRole doesn't shadow it
    if (typeof (prisma as any)?.organizationMember?.deleteMany === "function") {
      await (prisma as any).organizationMember.deleteMany({ where: { userId } });
    }
  }

  // Sync UserRole entry so session.user.roles reflects mapped role
  if (
    typeof prisma?.role?.upsert === "function" &&
    typeof prisma?.userRole?.deleteMany === "function"
  ) {
    const dbRole = await prisma.role.upsert({
      where: { name: role },
      create: { name: role, description: `SSO mapped role (${role})` },
      update: {},
    });
    await prisma.userRole.deleteMany({ where: { userId } });
    await prisma.userRole.create({
      data: { userId, roleId: dbRole.id },
    });
  }
}

export async function completeSsoLogin(params: {
  organizationSlug?: string;
  verification: SsoVerificationResult;
}): Promise<
  | {
      ok: true;
      user: {
        id: string;
        email: string;
        name: string | null;
        role: InstallationRole;
        matchedGroups: string[];
      };
    }
  | { ok: false; errorCode: SsoErrorCode; errorMessage: string }
> {
  const organizationSlug = params.organizationSlug || "default";
  const row = await (prisma as any).organizationSsoConfig.findUnique({
    where: { organizationSlug },
  });

  if (!row || !row.enabled) {
    return {
      ok: false,
      errorCode: "SSO_DISABLED",
      errorMessage: "SSO is disabled for this organization.",
    };
  }

  if (!params.verification.ok || !params.verification.identity) {
    await recordSsoAuditEvent({
      action: "sso.login.rejected",
      resource: organizationSlug,
      decision: "DENY",
      metadata: {
        providerType: row.providerType,
        reasonCode: params.verification.errorCode || "INVALID_SIGNATURE",
        detail: params.verification.errorMessage || "Assertion rejected",
      },
    });
    return {
      ok: false,
      errorCode: params.verification.errorCode || "INVALID_SIGNATURE",
      errorMessage: params.verification.errorMessage || "SSO verification failed.",
    };
  }

  const config = toConfigView(row);
  const { identity } = params.verification;
  const { role, matchedGroups } = resolveRoleFromIdpGroups(
    identity.groups,
    config.groupRoleMappings,
    config.defaultRole,
  );

  const user = await prisma.user.upsert({
    where: { email: identity.email },
    create: {
      email: identity.email,
      name: identity.name || identity.email.split("@")[0] || "SSO User",
      emailVerified: new Date(),
      lastSeenChangelogVersion: getLatestChangelogVersion(),
    },
    update: {
      ...(identity.name ? { name: identity.name } : {}),
    },
  });

  await syncSsoUserRole(user.id, role);

  await recordSsoAuditEvent({
    userId: user.id,
    action: "sso.login.success",
    resource: organizationSlug,
    decision: "ALLOW",
    metadata: {
      providerType: config.providerType,
      displayName: config.displayName,
      mappedRole: role,
      matchedGroups,
    },
  });

  return {
    ok: true,
    user: {
      id: user.id,
      email: identity.email,
      name: user.name ?? null,
      role,
      matchedGroups,
    },
  };
}

// --- Short-lived Single-Use SSO Login Ticket for NextAuth Credentials Exchange ---

const globalForSsoTickets = globalThis as typeof globalThis & {
  __secureflowConsumedSsoTickets?: Set<string>;
};
const consumedSsoTickets =
  globalForSsoTickets.__secureflowConsumedSsoTickets ??
  (globalForSsoTickets.__secureflowConsumedSsoTickets = new Set<string>());

function getTicketSigningKey(): Buffer {
  const secret =
    process.env.AUTH_SECRET || process.env.NEXTAUTH_SECRET || "secureflow-sso-ticket-secret";
  return crypto.createHash("sha256").update(secret, "utf8").digest();
}

export function createSsoLoginTicket(user: {
  id: string;
  email: string;
  name: string | null;
  role: InstallationRole;
}): string {
  const payload = {
    uid: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    jti: crypto.randomUUID(),
    exp: Date.now() + 60_000, // 60 seconds
  };
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", getTicketSigningKey()).update(body).digest("base64url");
  return `${body}.${sig}`;
}

export function consumeSsoLoginTicket(ticket: string): {
  id: string;
  email: string;
  name: string | null;
  role: InstallationRole;
} | null {
  if (!ticket || !ticket.includes(".")) return null;
  const [body, sig] = ticket.split(".");
  if (!body || !sig) return null;

  const expectedSig = crypto
    .createHmac("sha256", getTicketSigningKey())
    .update(body)
    .digest("base64url");
  const sigBuf = Buffer.from(sig, "utf8");
  const expBuf = Buffer.from(expectedSig, "utf8");
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  const parsed = decodeBase64UrlJson<{
    uid?: string;
    email?: string;
    name?: string | null;
    role?: string;
    jti?: string;
    exp?: number;
  }>(body);

  if (!parsed?.uid || !parsed.email || !parsed.jti || typeof parsed.exp !== "number") {
    return null;
  }
  if (Date.now() > parsed.exp || consumedSsoTickets.has(parsed.jti)) {
    return null;
  }

  consumedSsoTickets.add(parsed.jti);
  if (consumedSsoTickets.size > 5000) {
    consumedSsoTickets.clear();
  }

  return {
    id: parsed.uid,
    email: parsed.email,
    name: parsed.name ?? null,
    role: normalizeInstallationRole(parsed.role, "VIEWER"),
  };
}

/**
 * Signs a SAML 2.0 XML response with an RSA-SHA256 XMLDSig signature (primarily for tests).
 */
export function createSignedSamlResponseForTest(params: {
  issuer: string;
  audience: string;
  email: string;
  name?: string;
  groups?: string[];
  groupClaimName?: string;
  privateKeyPem: string;
  notBefore?: string;
  notOnOrAfter?: string;
}): string {
  const assertionId = `_assert_${crypto.randomUUID().replace(/-/g, "")}`;
  const responseId = `_resp_${crypto.randomUUID().replace(/-/g, "")}`;
  const now = new Date();
  const nb = params.notBefore ?? new Date(now.getTime() - 60_000).toISOString();
  const noa = params.notOnOrAfter ?? new Date(now.getTime() + 300_000).toISOString();
  const groupAttrName = params.groupClaimName || "groups";
  const groupValues = (params.groups ?? [])
    .map((g) => `<saml:AttributeValue>${g}</saml:AttributeValue>`)
    .join("");

  const unsignedAssertion = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${assertionId}" Version="2.0"><saml:Issuer>${params.issuer}</saml:Issuer><saml:Subject><saml:NameID>${params.email}</saml:NameID></saml:Subject><saml:Conditions NotBefore="${nb}" NotOnOrAfter="${noa}"><saml:AudienceRestriction><saml:Audience>${params.audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>${params.email}</saml:AttributeValue></saml:Attribute>${params.name ? `<saml:Attribute Name="name"><saml:AttributeValue>${params.name}</saml:AttributeValue></saml:Attribute>` : ""}${groupValues ? `<saml:Attribute Name="${groupAttrName}">${groupValues}</saml:Attribute>` : ""}</saml:AttributeStatement></saml:Assertion>`;

  const digest = crypto.createHash("sha256").update(unsignedAssertion, "utf8").digest("base64");
  const signedInfo = `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#${assertionId}"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>${digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;

  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signedInfo, "utf8");
  const signatureValue = signer.sign(params.privateKeyPem, "base64");

  const signatureBlock = `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${signedInfo}<ds:SignatureValue>${signatureValue}</ds:SignatureValue></ds:Signature>`;
  const signedAssertion = unsignedAssertion.replace(
    "</saml:Issuer>",
    `</saml:Issuer>${signatureBlock}`,
  );

  return `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="${responseId}" Version="2.0"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${params.issuer}</saml:Issuer>${signedAssertion}</samlp:Response>`;
}
