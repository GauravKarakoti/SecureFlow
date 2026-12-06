import net from "node:net";

export type SsrfReasonCode =
  | "INVALID_URL"
  | "UNSAFE_SCHEME"
  | "EMBEDDED_CREDENTIALS"
  | "OBFUSCATED_HOST"
  | "METADATA_ENDPOINT"
  | "PRIVATE_IP"
  | "INTERNAL_TLD";

export interface SsrfValidationResult {
  safe: boolean;
  reasonCode?: SsrfReasonCode;
  message?: string;
  normalizedHost?: string;
}

const METADATA_HOSTS = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
  "fd00:ec2::254",
]);

const INTERNAL_SUFFIXES = [
  ".local",
  ".internal",
  ".lan",
  ".corp",
  ".localhost",
  ".cluster.local",
  ".arpa",
  ".home",
  ".test",
  ".invalid",
];

function isPrivateOrReservedIpv4Parts(a: number, b: number, c: number, d: number): boolean {
  if (a === 0 || a === 127 || a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  if (a === 255 && b === 255 && c === 255 && d === 255) return true;
  return false;
}

export function detectObfuscatedIpv4Host(hostname: string): string | null {
  // Single integer (decimal or hex)
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(hostname)) {
    const val = hostname.toLowerCase().startsWith("0x")
      ? Number.parseInt(hostname, 16)
      : Number.parseInt(hostname, 10);
    if (Number.isFinite(val) && val >= 0 && val <= 0xffffffff) {
      return [
        (val >>> 24) & 0xff,
        (val >>> 16) & 0xff,
        (val >>> 8) & 0xff,
        val & 0xff,
      ].join(".");
    }
  }

  // Dotted with octal/hex octets or shorthand < 4 parts
  if (/^[0-9a-fx.]+$/i.test(hostname) && hostname.includes(".")) {
    const parts = hostname.split(".");
    const hasOctalOrHex = parts.some(
      (p) => /^0x[0-9a-f]+$/i.test(p) || (p.length > 1 && p.startsWith("0") && /^[0-7]+$/.test(p)),
    );
    const isShorthand = parts.length >= 2 && parts.length < 4 && parts.every((p) => /^\d+$/.test(p));
    if (hasOctalOrHex || isShorthand) {
      return hostname;
    }
  }

  return null;
}

export function isBlockedIpv6Host(hostname: string): boolean {
  const norm = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (norm === "::1" || norm === "::") return true;
  if (norm.startsWith("fe80:") || norm.startsWith("fc") || norm.startsWith("fd")) return true;
  if (norm.startsWith("::ffff:")) {
    const mapped = norm.slice("::ffff:".length);
    if (net.isIPv4(mapped)) {
      const [a, b, c, d] = mapped.split(".").map(Number) as [number, number, number, number];
      return isPrivateOrReservedIpv4Parts(a, b, c, d);
    }
    return true;
  }
  return false;
}

export function validateOutboundUrlSafety(
  rawUrl: string,
  options: { allowHttp?: boolean } = {},
): SsrfValidationResult {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { safe: false, reasonCode: "INVALID_URL", message: "URL is empty or invalid" };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { safe: false, reasonCode: "INVALID_URL", message: "Malformed URL" };
  }

  const allowedProtocols = options.allowHttp ? ["https:", "http:"] : ["https:"];
  if (!allowedProtocols.includes(parsed.protocol)) {
    return {
      safe: false,
      reasonCode: "UNSAFE_SCHEME",
      message: `Disallowed URL protocol "${parsed.protocol}"`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      safe: false,
      reasonCode: "EMBEDDED_CREDENTIALS",
      message: "URL must not contain embedded credentials",
    };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) {
    return { safe: false, reasonCode: "INVALID_URL", message: "URL hostname is empty" };
  }

  if (METADATA_HOSTS.has(host)) {
    return {
      safe: false,
      reasonCode: "METADATA_ENDPOINT",
      message: `Blocked cloud metadata endpoint "${host}"`,
      normalizedHost: host,
    };
  }

  const rawAuthority = rawUrl
    .trim()
    .replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "")
    .split(/[/?#]/)[0]!
    .split("@")
    .pop()!
    .replace(/:\d+$/, "")
    .toLowerCase();

  const obfuscated = detectObfuscatedIpv4Host(rawAuthority) ?? detectObfuscatedIpv4Host(host);
  if (obfuscated !== null) {
    return {
      safe: false,
      reasonCode: "OBFUSCATED_HOST",
      message: `Blocked obfuscated IPv4 host "${rawAuthority}"`,
      normalizedHost: obfuscated,
    };
  }

  if (host === "localhost" || INTERNAL_SUFFIXES.some((s) => host.endsWith(s))) {
    return {
      safe: false,
      reasonCode: "INTERNAL_TLD",
      message: `Blocked internal hostname "${host}"`,
      normalizedHost: host,
    };
  }

  const ipFamily = net.isIP(host);
  if (ipFamily === 4) {
    const [a, b, c, d] = host.split(".").map(Number) as [number, number, number, number];
    if (isPrivateOrReservedIpv4Parts(a, b, c, d)) {
      return {
        safe: false,
        reasonCode: "PRIVATE_IP",
        message: `Blocked private or reserved IPv4 address "${host}"`,
        normalizedHost: host,
      };
    }
  } else if (ipFamily === 6) {
    if (isBlockedIpv6Host(host)) {
      return {
        safe: false,
        reasonCode: "PRIVATE_IP",
        message: `Blocked private or reserved IPv6 address "${host}"`,
        normalizedHost: host,
      };
    }
  }

  return { safe: true, normalizedHost: host };
}
