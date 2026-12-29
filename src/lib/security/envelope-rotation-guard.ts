import crypto from "node:crypto";

export interface EncryptedFindingEnvelope {
  v: 1;
  keyId: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

export type EnvelopeKeyRing = Readonly<Record<string, Buffer | string>>;

export type EnvelopeDecryptResult =
  | { ok: true; plaintext: string }
  | { ok: false; code: "UNKNOWN_KEY_ID" | "MALFORMED_ENVELOPE" | "AEAD_AUTH_FAILED" };

function normalizeAesKey(raw: Buffer | string): Buffer {
  if (Buffer.isBuffer(raw) && raw.length === 32) return raw;
  return crypto.createHash("sha256").update(raw).digest();
}

export function encryptFindingEnvelope(
  plaintext: string,
  keyRing: EnvelopeKeyRing,
  options: { activeKeyId: string; aad: string },
): EncryptedFindingEnvelope {
  const rawKey = keyRing[options.activeKeyId];
  if (!rawKey) {
    throw new Error(`UNKNOWN_KEY_ID: ${options.activeKeyId}`);
  }
  const key = normalizeAesKey(rawKey);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(options.aad, "utf8"));
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    v: 1,
    keyId: options.activeKeyId,
    iv: iv.toString("base64url"),
    tag: tag.toString("base64url"),
    ciphertext: encrypted.toString("base64url"),
  };
}

export function decryptFindingEnvelope(
  envelope: EncryptedFindingEnvelope,
  keyRing: EnvelopeKeyRing,
  options: { aad: string },
): EnvelopeDecryptResult {
  if (!envelope || envelope.v !== 1 || !envelope.keyId || !envelope.iv || !envelope.tag) {
    return { ok: false, code: "MALFORMED_ENVELOPE" };
  }
  const rawKey = keyRing[envelope.keyId];
  if (!rawKey) {
    return { ok: false, code: "UNKNOWN_KEY_ID" };
  }
  try {
    const key = normalizeAesKey(rawKey);
    const iv = Buffer.from(envelope.iv, "base64url");
    const tag = Buffer.from(envelope.tag, "base64url");
    const ct = Buffer.from(envelope.ciphertext, "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(Buffer.from(options.aad, "utf8"));
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
    return { ok: true, plaintext: decrypted };
  } catch {
    return { ok: false, code: "AEAD_AUTH_FAILED" };
  }
}

export function rotateFindingEnvelope(
  envelope: EncryptedFindingEnvelope,
  keyRing: EnvelopeKeyRing,
  targetKeyId: string,
  aad: string,
): { ok: true; envelope: EncryptedFindingEnvelope } | { ok: false; code: string } {
  const dec = decryptFindingEnvelope(envelope, keyRing, { aad });
  if (!dec.ok) {
    return { ok: false, code: dec.code };
  }
  if (!keyRing[targetKeyId]) {
    return { ok: false, code: "UNKNOWN_KEY_ID" };
  }
  return {
    ok: true,
    envelope: encryptFindingEnvelope(dec.plaintext, keyRing, { activeKeyId: targetKeyId, aad }),
  };
}
