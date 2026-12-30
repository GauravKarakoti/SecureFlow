import {
  createHash,
  createHmac,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";

export type IntentEnvelopeAlgorithm = "Ed25519" | "HS256";

export interface IntentEnvelopeHeader {
  alg: IntentEnvelopeAlgorithm;
  keyId: string;
  version: "armoriq-envelope-v1";
}

export interface IntentEnvelopeClaims {
  intentId: string;
  agentId: string;
  intentHash: string;
  nonce: string;
  issuedAtMs: number;
  expiresAtMs: number;
}

export interface SignedIntentEnvelope {
  header: IntentEnvelopeHeader;
  claims: IntentEnvelopeClaims;
  signature: string;
}

export type EnvelopeSigningCredentials =
  | {
      alg: "HS256";
      keyId?: string;
      hmacSecret: string;
    }
  | {
      alg: "Ed25519";
      keyId?: string;
      privateKeyPem: string;
    };

export type EnvelopeVerificationCredentials =
  | {
      alg: "HS256";
      hmacSecret: string;
    }
  | {
      alg: "Ed25519";
      publicKeyPem: string;
    };

const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;

/**
 * Generates an ephemeral Ed25519 key pair in PEM format for asymmetric envelope signing.
 */
export function generateEd25519IntentKeyPair(): {
  publicKeyPem: string;
  privateKeyPem: string;
} {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

/**
 * Generates a cryptographically random 128-bit URL-safe nonce.
 */
export function generateEnvelopeNonce(bytes: number = 16): string {
  return randomBytes(Math.max(12, Math.floor(bytes))).toString("base64url");
}

/**
 * Validates structural safety and minimum entropy length of a replay nonce.
 */
export function isValidEnvelopeNonce(nonce: unknown): nonce is string {
  return typeof nonce === "string" && NONCE_PATTERN.test(nonce);
}

function buildEnvelopeSigningBytes(
  header: IntentEnvelopeHeader,
  claims: IntentEnvelopeClaims,
): Buffer {
  const canonical = JSON.stringify({
    v: header.version,
    alg: header.alg,
    kid: header.keyId,
    intentId: claims.intentId,
    agentId: claims.agentId,
    intentHash: claims.intentHash,
    nonce: claims.nonce,
    issuedAtMs: claims.issuedAtMs,
    expiresAtMs: claims.expiresAtMs,
  });
  const digest = createHash("sha256").update(canonical, "utf8").digest("hex");
  return Buffer.from(`armoriq-intent-v1:${digest}`, "utf8");
}

/**
 * Signs an ArmorIQ intent envelope using either Ed25519 or HMAC-SHA256 with an explicit
 * random nonce and bounded validity window.
 */
export function signIntentEnvelope(
  input: {
    intentId: string;
    agentId: string;
    intentHash: string;
    nonce?: string;
    issuedAtMs?: number;
    ttlMs?: number;
  },
  credentials: EnvelopeSigningCredentials,
): SignedIntentEnvelope {
  const issuedAtMs = input.issuedAtMs ?? Date.now();
  const ttlMs = Math.max(1_000, input.ttlMs ?? 300_000);
  const nonce = input.nonce ?? generateEnvelopeNonce();
  if (!isValidEnvelopeNonce(nonce)) {
    throw new Error("Invalid intent envelope nonce: must be 16..128 base64url characters.");
  }

  const header: IntentEnvelopeHeader = {
    alg: credentials.alg,
    keyId:
      credentials.keyId?.trim() ||
      (credentials.alg === "Ed25519" ? "ed25519-default" : "hmac-default"),
    version: "armoriq-envelope-v1",
  };
  const claims: IntentEnvelopeClaims = {
    intentId: input.intentId,
    agentId: input.agentId,
    intentHash: input.intentHash,
    nonce,
    issuedAtMs,
    expiresAtMs: issuedAtMs + ttlMs,
  };

  const payload = buildEnvelopeSigningBytes(header, claims);
  let signature: string;

  if (credentials.alg === "Ed25519") {
    signature = cryptoSign(null, payload, credentials.privateKeyPem).toString("base64url");
  } else {
    if (!credentials.hmacSecret.trim()) {
      throw new Error("HS256 envelope secret cannot be empty.");
    }
    signature = createHmac("sha256", credentials.hmacSecret).update(payload).digest("base64url");
  }

  return { header, claims, signature };
}

export interface EnvelopeVerificationResult {
  valid: boolean;
  reasonCode?:
    | "MALFORMED_ENVELOPE"
    | "ALGORITHM_MISMATCH"
    | "INVALID_NONCE"
    | "WINDOW_EXPIRED"
    | "CLOCK_SKEW_FUTURE"
    | "BINDING_MISMATCH"
    | "INVALID_SIGNATURE";
  reason?: string;
}

/**
 * Verifies cryptographic provenance (Ed25519 or HMAC-SHA256), outer-intent binding,
 * nonce structure, and clock-skew-bounded temporal validity of a SignedIntentEnvelope.
 */
export function verifyIntentEnvelope(
  envelope: SignedIntentEnvelope,
  credentials: EnvelopeVerificationCredentials,
  options: {
    nowMs?: number;
    maxClockSkewMs?: number;
    expectedIntentId?: string;
    expectedAgentId?: string;
    expectedIntentHash?: string;
  } = {},
): EnvelopeVerificationResult {
  if (
    !envelope ||
    typeof envelope !== "object" ||
    !envelope.header ||
    !envelope.claims ||
    typeof envelope.signature !== "string"
  ) {
    return {
      valid: false,
      reasonCode: "MALFORMED_ENVELOPE",
      reason: "Malformed signed intent envelope.",
    };
  }

  if (
    envelope.header.alg !== credentials.alg ||
    envelope.header.version !== "armoriq-envelope-v1"
  ) {
    return {
      valid: false,
      reasonCode: "ALGORITHM_MISMATCH",
      reason: `Envelope algorithm/version mismatch (got ${envelope.header.alg}, expected ${credentials.alg}).`,
    };
  }

  if (!isValidEnvelopeNonce(envelope.claims.nonce)) {
    return {
      valid: false,
      reasonCode: "INVALID_NONCE",
      reason: "Envelope nonce is missing or malformed.",
    };
  }

  const nowMs = options.nowMs ?? Date.now();
  const maxClockSkewMs = Math.max(0, options.maxClockSkewMs ?? 30_000);
  if (
    !Number.isFinite(envelope.claims.issuedAtMs) ||
    !Number.isFinite(envelope.claims.expiresAtMs) ||
    envelope.claims.expiresAtMs < envelope.claims.issuedAtMs
  ) {
    return {
      valid: false,
      reasonCode: "MALFORMED_ENVELOPE",
      reason: "Invalid envelope timestamps.",
    };
  }
  if (envelope.claims.issuedAtMs > nowMs + maxClockSkewMs) {
    return {
      valid: false,
      reasonCode: "CLOCK_SKEW_FUTURE",
      reason: "Envelope issuedAtMs exceeds allowed future clock skew.",
    };
  }
  if (nowMs > envelope.claims.expiresAtMs + maxClockSkewMs) {
    return {
      valid: false,
      reasonCode: "WINDOW_EXPIRED",
      reason: "Intent envelope has expired.",
    };
  }

  if (
    (options.expectedIntentId && envelope.claims.intentId !== options.expectedIntentId) ||
    (options.expectedAgentId && envelope.claims.agentId !== options.expectedAgentId) ||
    (options.expectedIntentHash && envelope.claims.intentHash !== options.expectedIntentHash)
  ) {
    return {
      valid: false,
      reasonCode: "BINDING_MISMATCH",
      reason: "Envelope claims do not match outer signed intent identity or payload hash.",
    };
  }

  const payload = buildEnvelopeSigningBytes(envelope.header, envelope.claims);

  try {
    if (credentials.alg === "Ed25519") {
      const sigBuf = Buffer.from(envelope.signature, "base64url");
      const ok = cryptoVerify(null, payload, credentials.publicKeyPem, sigBuf);
      if (!ok) {
        return {
          valid: false,
          reasonCode: "INVALID_SIGNATURE",
          reason: "Ed25519 envelope signature verification failed.",
        };
      }
      return { valid: true };
    }

    const expectedSig = createHmac("sha256", credentials.hmacSecret)
      .update(payload)
      .digest("base64url");
    const sigBuf = Buffer.from(envelope.signature, "utf8");
    const expBuf = Buffer.from(expectedSig, "utf8");
    if (sigBuf.length !== expBuf.length || !timingSafeEqual(sigBuf, expBuf)) {
      return {
        valid: false,
        reasonCode: "INVALID_SIGNATURE",
        reason: "HS256 envelope HMAC signature verification failed.",
      };
    }
    return { valid: true };
  } catch {
    return {
      valid: false,
      reasonCode: "INVALID_SIGNATURE",
      reason: "Cryptographic verification threw on malformed envelope signature or key.",
    };
  }
}

/**
 * Bounded single-use nonce consumption guard for replay protection across distributed checks.
 */
export function buildReplayCompositeKey(intentId: string, nonce?: string | null): string {
  return nonce ? `${intentId}::nonce:${nonce}` : intentId;
}
