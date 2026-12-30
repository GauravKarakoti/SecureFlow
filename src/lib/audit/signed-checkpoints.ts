/**
 * Signed Audit Chain Checkpoints & Rotating Key Verification (#3260)
 *
 * Prevents an attacker with direct database write access from silently rewriting
 * the entire SHA-256 AuditLog hash chain by periodically signing `(chainHead,
 * entryCount, timestamp)` with an external asymmetric signing key (Ed25519,
 * ECDSA P-256, or RSA) that is rotated by `keyId` and stored outside PostgreSQL.
 */

import crypto from "node:crypto";
import { AUDIT_LOG_GENESIS_HASH, canonicalizeAuditJson } from "./hash-utils";

export const AUDIT_CHECKPOINT_DOMAIN = "SECUREFLOW_AUDIT_CHECKPOINT_V1";

export type AuditCheckpointAlgorithm = "Ed25519" | "SHA256-ECDSA" | "SHA256-RSA";

export type AuditKeyStatus = "active" | "retired" | "revoked";

export interface AuditPublicKeyEntry {
  keyId: string;
  publicKeyPem: string;
  status: AuditKeyStatus;
  createdAt?: string;
  retiredAt?: string;
  revokedAt?: string;
}

export interface AuditCheckpointSignerConfig {
  keyId: string;
  privateKeyPem: string;
  publicKeyPem?: string;
  algorithm?: AuditCheckpointAlgorithm;
}

export interface AuditChainCheckpointPayload {
  version: 1;
  checkpointId: string;
  chainHead: string;
  previousChainHead?: string | null;
  entryCount: number;
  timestamp: string;
  firstEntryTimestamp?: string | null;
  lastEntryTimestamp?: string | null;
  keyId: string;
  algorithm: AuditCheckpointAlgorithm;
}

export interface SignedAuditChainCheckpoint extends AuditChainCheckpointPayload {
  signature: string;
}

export type CheckpointSignatureVerifyFailureCode =
  | "INVALID_CHECKPOINT_FORMAT"
  | "UNKNOWN_SIGNING_KEY"
  | "REVOKED_SIGNING_KEY"
  | "UNSUPPORTED_ALGORITHM"
  | "INVALID_CHECKPOINT_SIGNATURE";

export interface CheckpointSignatureVerifyResult {
  valid: boolean;
  reasonCode?: CheckpointSignatureVerifyFailureCode;
  reason?: string;
  keyStatus?: AuditKeyStatus;
}

export function normalizePemString(raw: string): string {
  return raw.replace(/\\n/g, "\n").trim();
}

export function detectAsymmetricAlgorithm(key: crypto.KeyObject): AuditCheckpointAlgorithm {
  const type = key.asymmetricKeyType;
  if (type === "ed25519") return "Ed25519";
  if (type === "ec") return "SHA256-ECDSA";
  if (type === "rsa" || type === "rsa-pss") return "SHA256-RSA";
  throw new Error(`Unsupported audit checkpoint key type: ${String(type)}`);
}

/**
 * Generates a fresh Ed25519 keypair in PEM format for audit checkpoint signing and rotation.
 */
export function generateAuditCheckpointKeyPair(
  keyId = `audit-${new Date().toISOString().slice(0, 10)}`,
): {
  keyId: string;
  publicKeyPem: string;
  privateKeyPem: string;
  algorithm: "Ed25519";
} {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return {
    keyId,
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
    algorithm: "Ed25519",
  };
}

/**
 * Computes the canonical byte payload signed for a checkpoint.
 */
export function serializeCheckpointSigningPayload(payload: AuditChainCheckpointPayload): Buffer {
  const canonicalPayload = canonicalizeAuditJson({
    version: payload.version,
    checkpointId: payload.checkpointId,
    chainHead: payload.chainHead,
    previousChainHead: payload.previousChainHead ?? null,
    entryCount: payload.entryCount,
    timestamp: payload.timestamp,
    firstEntryTimestamp: payload.firstEntryTimestamp ?? null,
    lastEntryTimestamp: payload.lastEntryTimestamp ?? null,
    keyId: payload.keyId,
    algorithm: payload.algorithm,
  });
  return Buffer.from(`${AUDIT_CHECKPOINT_DOMAIN}|${canonicalPayload}`, "utf8");
}

/**
 * Loads the active checkpoint signing key from environment variables.
 *
 * Supports:
 * - `AUDIT_CHECKPOINT_KEY_ID` + `AUDIT_CHECKPOINT_PRIVATE_KEY`
 * - `AUDIT_CHECKPOINT_SIGNING_KEYS`: JSON array of `{ keyId, privateKeyPem, status }`
 *   selecting the active entry (`status === "active"` or first entry).
 */
export function loadAuditCheckpointSignerFromEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): AuditCheckpointSignerConfig | null {
  const rawKeyring = env.AUDIT_CHECKPOINT_SIGNING_KEYS?.trim();
  if (rawKeyring) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawKeyring);
    } catch {
      throw new Error("AUDIT_CHECKPOINT_SIGNING_KEYS must be valid JSON.");
    }
    if (Array.isArray(parsed) && parsed.length > 0) {
      const preferredKeyId = env.AUDIT_CHECKPOINT_KEY_ID?.trim();
      const entries = parsed.filter(
        (item): item is Record<string, unknown> => Boolean(item) && typeof item === "object",
      );
      const chosen =
        (preferredKeyId
          ? entries.find((k) => k.keyId === preferredKeyId && k.status !== "revoked")
          : entries.find((k) => k.status === "active")) ??
        entries.find((k) => k.status !== "revoked");
      if (chosen && typeof chosen.keyId === "string" && typeof chosen.privateKeyPem === "string") {
        return {
          keyId: chosen.keyId.trim(),
          privateKeyPem: normalizePemString(chosen.privateKeyPem),
          ...(typeof chosen.publicKeyPem === "string"
            ? { publicKeyPem: normalizePemString(chosen.publicKeyPem) }
            : {}),
        };
      }
    }
  }

  const rawPrivateKey = env.AUDIT_CHECKPOINT_PRIVATE_KEY?.trim();
  if (!rawPrivateKey) return null;

  const keyId = env.AUDIT_CHECKPOINT_KEY_ID?.trim() || "audit-v1";
  const privateKeyPem = normalizePemString(rawPrivateKey);
  const derivedPublic = crypto.createPublicKey(privateKeyPem).export({
    type: "spki",
    format: "pem",
  }) as string;

  return {
    keyId,
    privateKeyPem,
    publicKeyPem: derivedPublic,
  };
}

/**
 * Parses public key distributions in any supported format:
 * - Array of `{ keyId, publicKeyPem | publicKey, status?, createdAt?, retiredAt?, revokedAt? }`
 * - Wrapper object `{ keys: [...] }`
 * - Map `{ [keyId]: publicKeyPem | { publicKeyPem | publicKey, status? } }`
 */
export function parseAuditPublicKeySet(input: unknown): AuditPublicKeyEntry[] {
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) return [];
    const parsed = JSON.parse(trimmed) as unknown;
    return parseAuditPublicKeySet(parsed);
  }

  if (Array.isArray(input)) {
    const out: AuditPublicKeyEntry[] = [];
    for (const item of input) {
      if (!item || typeof item !== "object") continue;
      const obj = item as Record<string, unknown>;
      const keyId = typeof obj.keyId === "string" ? obj.keyId.trim() : "";
      const rawPem =
        typeof obj.publicKeyPem === "string"
          ? obj.publicKeyPem
          : typeof obj.publicKey === "string"
            ? obj.publicKey
            : "";
      if (!keyId || !rawPem.trim()) continue;
      const rawStatus = typeof obj.status === "string" ? obj.status.toLowerCase() : "active";
      const status: AuditKeyStatus =
        rawStatus === "retired" || rawStatus === "revoked" ? rawStatus : "active";
      out.push({
        keyId,
        publicKeyPem: normalizePemString(rawPem),
        status,
        ...(typeof obj.createdAt === "string" ? { createdAt: obj.createdAt } : {}),
        ...(typeof obj.retiredAt === "string" ? { retiredAt: obj.retiredAt } : {}),
        ...(typeof obj.revokedAt === "string" ? { revokedAt: obj.revokedAt } : {}),
      });
    }
    return out;
  }

  if (input && typeof input === "object") {
    const obj = input as Record<string, unknown>;
    if (Array.isArray(obj.keys)) {
      return parseAuditPublicKeySet(obj.keys);
    }
    const out: AuditPublicKeyEntry[] = [];
    for (const [keyId, val] of Object.entries(obj)) {
      if (!keyId.trim()) continue;
      if (typeof val === "string" && val.trim()) {
        out.push({
          keyId: keyId.trim(),
          publicKeyPem: normalizePemString(val),
          status: "active",
        });
      } else if (val && typeof val === "object") {
        const entry = val as Record<string, unknown>;
        const rawPem =
          typeof entry.publicKeyPem === "string"
            ? entry.publicKeyPem
            : typeof entry.publicKey === "string"
              ? entry.publicKey
              : "";
        if (!rawPem.trim()) continue;
        const rawStatus = typeof entry.status === "string" ? entry.status.toLowerCase() : "active";
        const status: AuditKeyStatus =
          rawStatus === "retired" || rawStatus === "revoked" ? rawStatus : "active";
        out.push({
          keyId: keyId.trim(),
          publicKeyPem: normalizePemString(rawPem),
          status,
          ...(typeof entry.createdAt === "string" ? { createdAt: entry.createdAt } : {}),
          ...(typeof entry.retiredAt === "string" ? { retiredAt: entry.retiredAt } : {}),
          ...(typeof entry.revokedAt === "string" ? { revokedAt: entry.revokedAt } : {}),
        });
      }
    }
    return out;
  }

  return [];
}

/**
 * Signs an audit chain head snapshot with the configured rotating private key.
 */
export function signAuditChainCheckpoint(input: {
  chainHead?: string;
  previousChainHead?: string | null;
  entryCount: number;
  timestamp?: Date | string;
  firstEntryTimestamp?: Date | string | null;
  lastEntryTimestamp?: Date | string | null;
  checkpointId?: string;
  signer: AuditCheckpointSignerConfig;
}): SignedAuditChainCheckpoint {
  if (!Number.isInteger(input.entryCount) || input.entryCount < 0) {
    throw new Error(`Invalid audit entryCount: ${String(input.entryCount)}`);
  }

  const keyId = input.signer.keyId.trim();
  if (!keyId) {
    throw new Error("Signing keyId is required.");
  }

  const privateKey = crypto.createPrivateKey(normalizePemString(input.signer.privateKeyPem));
  const algorithm = input.signer.algorithm ?? detectAsymmetricAlgorithm(privateKey);

  const timestampIso =
    input.timestamp instanceof Date
      ? input.timestamp.toISOString()
      : input.timestamp
        ? new Date(input.timestamp).toISOString()
        : new Date().toISOString();

  const firstEntryIso =
    input.firstEntryTimestamp instanceof Date
      ? input.firstEntryTimestamp.toISOString()
      : input.firstEntryTimestamp
        ? new Date(input.firstEntryTimestamp).toISOString()
        : null;

  const lastEntryIso =
    input.lastEntryTimestamp instanceof Date
      ? input.lastEntryTimestamp.toISOString()
      : input.lastEntryTimestamp
        ? new Date(input.lastEntryTimestamp).toISOString()
        : null;

  const chainHead = (input.chainHead?.trim() || AUDIT_LOG_GENESIS_HASH).toLowerCase();

  const payload: AuditChainCheckpointPayload = {
    version: 1,
    checkpointId: input.checkpointId?.trim() || `chk_${crypto.randomUUID()}`,
    chainHead,
    previousChainHead: input.previousChainHead ?? null,
    entryCount: input.entryCount,
    timestamp: timestampIso,
    firstEntryTimestamp: firstEntryIso,
    lastEntryTimestamp: lastEntryIso,
    keyId,
    algorithm,
  };

  const signingBytes = serializeCheckpointSigningPayload(payload);
  const sigBuf =
    algorithm === "Ed25519"
      ? crypto.sign(null, signingBytes, privateKey)
      : crypto.sign("sha256", signingBytes, privateKey);

  return {
    ...payload,
    signature: sigBuf.toString("base64"),
  };
}

/**
 * Verifies a signed checkpoint against a public key registry without database access.
 * Supports key rotation by matching `checkpoint.keyId` against active or retired public keys
 * while rejecting unknown or explicitly revoked keys.
 */
export function verifySignedChainCheckpoint(
  checkpoint: SignedAuditChainCheckpoint,
  publicKeysInput: readonly AuditPublicKeyEntry[] | Record<string, string> | string,
): CheckpointSignatureVerifyResult {
  if (
    !checkpoint ||
    typeof checkpoint !== "object" ||
    checkpoint.version !== 1 ||
    typeof checkpoint.chainHead !== "string" ||
    !Number.isInteger(checkpoint.entryCount) ||
    checkpoint.entryCount < 0 ||
    typeof checkpoint.timestamp !== "string" ||
    typeof checkpoint.keyId !== "string" ||
    typeof checkpoint.signature !== "string"
  ) {
    return {
      valid: false,
      reasonCode: "INVALID_CHECKPOINT_FORMAT",
      reason:
        "Malformed checkpoint payload or missing required fields (chainHead, entryCount, timestamp, keyId, signature).",
    };
  }

  const parsedTs = Date.parse(checkpoint.timestamp);
  if (!Number.isFinite(parsedTs)) {
    return {
      valid: false,
      reasonCode: "INVALID_CHECKPOINT_FORMAT",
      reason: `Invalid checkpoint timestamp: ${checkpoint.timestamp}`,
    };
  }

  const keys = Array.isArray(publicKeysInput)
    ? publicKeysInput
    : parseAuditPublicKeySet(publicKeysInput);

  const matchingKey = keys.find((k) => k.keyId === checkpoint.keyId);
  if (!matchingKey) {
    return {
      valid: false,
      reasonCode: "UNKNOWN_SIGNING_KEY",
      reason: `No public key registered for keyId "${checkpoint.keyId}".`,
    };
  }

  if (matchingKey.status === "revoked") {
    return {
      valid: false,
      reasonCode: "REVOKED_SIGNING_KEY",
      reason: `Signing key "${checkpoint.keyId}" has been revoked.`,
      keyStatus: "revoked",
    };
  }

  if (
    checkpoint.algorithm !== "Ed25519" &&
    checkpoint.algorithm !== "SHA256-ECDSA" &&
    checkpoint.algorithm !== "SHA256-RSA"
  ) {
    return {
      valid: false,
      reasonCode: "UNSUPPORTED_ALGORITHM",
      reason: `Unsupported checkpoint signature algorithm: ${String(checkpoint.algorithm)}`,
      keyStatus: matchingKey.status,
    };
  }

  try {
    const publicKey = crypto.createPublicKey(normalizePemString(matchingKey.publicKeyPem));
    const expectedAlg = detectAsymmetricAlgorithm(publicKey);
    if (expectedAlg !== checkpoint.algorithm) {
      return {
        valid: false,
        reasonCode: "INVALID_CHECKPOINT_SIGNATURE",
        reason: `Checkpoint algorithm "${checkpoint.algorithm}" does not match public key type "${expectedAlg}".`,
        keyStatus: matchingKey.status,
      };
    }

    const signingBytes = serializeCheckpointSigningPayload(checkpoint);
    const sigBytes = Buffer.from(checkpoint.signature, "base64");
    const verified =
      checkpoint.algorithm === "Ed25519"
        ? crypto.verify(null, signingBytes, publicKey, sigBytes)
        : crypto.verify("sha256", signingBytes, publicKey, sigBytes);

    if (!verified) {
      return {
        valid: false,
        reasonCode: "INVALID_CHECKPOINT_SIGNATURE",
        reason: `Cryptographic signature verification failed for checkpoint ${checkpoint.checkpointId} (keyId=${checkpoint.keyId}).`,
        keyStatus: matchingKey.status,
      };
    }

    return {
      valid: true,
      keyStatus: matchingKey.status,
    };
  } catch (err) {
    return {
      valid: false,
      reasonCode: "INVALID_CHECKPOINT_SIGNATURE",
      reason: `Failed to verify signature with key "${checkpoint.keyId}": ${err instanceof Error ? err.message : String(err)}`,
      keyStatus: matchingKey.status,
    };
  }
}
