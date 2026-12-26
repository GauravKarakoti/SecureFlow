export type SsrfRejectionReason =
  | "INVALID_URL"
  | "DISALLOWED_SCHEME"
  | "EMBEDDED_CREDENTIALS_BLOCKED"
  | "PRIVATE_OR_METADATA_HOST_BLOCKED";

export interface OutboundUrlSafetyResult {
  safe: boolean;
  reason?: SsrfRejectionReason;
  normalizedUrl?: string;
}

export interface SecurityConfigAuditInput {
  nodeEnv: string;
  signingSecretLength: number;
  allowInsecureHttp?: boolean;
  mockAuthEnabled?: boolean;
}

export interface SecurityConfigAuditResult {
  valid: boolean;
  violations: string[];
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
  "169.254.169.254",
  "0.0.0.0",
  "::1",
  "[::1]",
]);

function isPrivateOrMetadataIpv4(hostname: string): boolean {
  const parts = hostname.split(".");
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;

  const [a, b] = nums as [number, number, number, number];
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  return false;
}

function isPrivateIpv6(hostname: string): boolean {
  const stripped = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!stripped.includes(":")) return false;
  if (stripped === "::1" || stripped === "::") return true;
  if (stripped.startsWith("fc") || stripped.startsWith("fd")) return true; // ULA fc00::/7
  if (stripped.startsWith("fe80:")) return true; // link-local
  if (stripped.startsWith("::ffff:")) {
    const mapped = stripped.slice("::ffff:".length);
    if (mapped.includes(".")) {
      return isPrivateOrMetadataIpv4(mapped);
    }
    const hexParts = mapped.split(":");
    if (hexParts.length === 2) {
      const hi = Number.parseInt(hexParts[0]!, 16);
      const lo = Number.parseInt(hexParts[1]!, 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateOrMetadataIpv4(ipv4);
      }
    }
  }
  return false;
}

export function validateOutboundUrlSafety(
  rawUrl: string,
  options: { allowHttpsOnly?: boolean } = {},
): OutboundUrlSafetyResult {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { safe: false, reason: "INVALID_URL" };
  }

  const allowHttpsOnly = options.allowHttpsOnly ?? true;
  if (allowHttpsOnly) {
    if (parsed.protocol !== "https:") {
      return { safe: false, reason: "DISALLOWED_SCHEME" };
    }
  } else if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { safe: false, reason: "DISALLOWED_SCHEME" };
  }

  if (parsed.username || parsed.password) {
    return { safe: false, reason: "EMBEDDED_CREDENTIALS_BLOCKED" };
  }

  const host = parsed.hostname.toLowerCase();
  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    isPrivateOrMetadataIpv4(host) ||
    isPrivateIpv6(host)
  ) {
    return { safe: false, reason: "PRIVATE_OR_METADATA_HOST_BLOCKED" };
  }

  return { safe: true, normalizedUrl: parsed.toString() };
}

export function evaluateProductionSecurityConfig(
  input: SecurityConfigAuditInput,
): SecurityConfigAuditResult {
  const violations: string[] = [];
  const isProd = input.nodeEnv.trim().toLowerCase() === "production";

  if (isProd && input.mockAuthEnabled) {
    violations.push("INSECURE_PROD_CONFIG: mockAuthEnabled must be false in production");
  }
  if (isProd && input.allowInsecureHttp) {
    violations.push("INSECURE_PROD_CONFIG: allowInsecureHttp must be false in production");
  }
  if (isProd && input.signingSecretLength < 32) {
    violations.push("INSECURE_PROD_CONFIG: signingSecretLength must be >= 32 bytes in production");
  }

  return {
    valid: violations.length === 0,
    violations,
  };
}
