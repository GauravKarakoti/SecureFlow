/**
 * Envelope Encryption & Pluggable Master Key / KMS Providers (#3259)
 *
 * Encrypts sensitive database columns (installation/OAuth tokens, notification
 * webhooks, webhook signing secrets, SSO secrets, and stored finding snippets)
 * using per-record 256-bit Data Encryption Keys (DEKs) wrapped by a versioned
 * Master Key (KEK) from environment secrets or an HTTP/external KMS provider.
 *
 * Envelope string format (fits cleanly in existing String/@db.Text columns):
 *   `env:v2:<keyVersion>:<wrappedDekB64Url>:<ivB64Url>:<tagB64Url>:<ciphertextB64Url>`
 *
 * Security invariants:
 * - Authenticated encryption (`aes-256-gcm`) for both payload and local KEK wrap.
 * - `keyVersion` and optional context string are authenticated as AAD.
 * - Plaintext values, DEKs, and master keys are NEVER included in logs or errors.
 */

import crypto from "node:crypto";
import { resolveSecretValue } from "@/lib/secret-config";

export const ENVELOPE_FORMAT_PREFIX = "env:v2:";
export const ENVELOPE_VERSION = 2;
export const ENVELOPE_CIPHER = "aes-256-gcm";
export const DEK_LENGTH_BYTES = 32;
export const ENVELOPE_IV_BYTES = 12;
export const ENVELOPE_TAG_BYTES = 16;

export type EnvelopeErrorCode =
  | "MISSING_MASTER_KEY"
  | "UNKNOWN_KEY_VERSION"
  | "MALFORMED_ENVELOPE"
  | "UNWRAP_FAILED"
  | "DECRYPT_FAILED"
  | "KMS_ERROR";

export class EnvelopeEncryptionError extends Error {
  constructor(
    public readonly code: EnvelopeErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "EnvelopeEncryptionError";
  }
}

export interface WrappedDekResult {
  keyVersion: string;
  wrappedDek: string;
  provider: string;
}

/**
 * Abstract Master Key / KMS key-wrapping provider.
 */
export interface KeyWrappingProvider {
  readonly name: string;
  getActiveKeyVersion(): string | Promise<string>;
  hasKeyVersion?(keyVersion: string): boolean | Promise<boolean>;
  wrapDek(
    dek: Buffer,
    options?: { keyVersion?: string; aad?: string },
  ): WrappedDekResult | Promise<WrappedDekResult>;
  unwrapDek(
    wrappedDek: string,
    keyVersion: string,
    options?: { aad?: string },
  ): Buffer | Promise<Buffer>;
}

/**
 * Normalizes a hex, base64, raw UTF-8 32-byte string, or passphrase into a 32-byte AES-256 key.
 */
export function normalizeMasterKey(raw: Buffer | string): Buffer {
  if (Buffer.isBuffer(raw)) {
    if (raw.length === 32) return Buffer.from(raw);
    if (raw.length === 0) {
      throw new EnvelopeEncryptionError("MISSING_MASTER_KEY", "Master key cannot be empty.");
    }
    return crypto.createHash("sha256").update(raw).digest();
  }

  const trimmed = String(raw ?? "").trim();
  if (!trimmed) {
    throw new EnvelopeEncryptionError("MISSING_MASTER_KEY", "Master key cannot be empty.");
  }

  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }

  if (/^[A-Za-z0-9+/]{43}=?$/.test(trimmed) || /^[A-Za-z0-9+/]{44}$/.test(trimmed)) {
    try {
      const buf = Buffer.from(trimmed, "base64");
      if (buf.length === 32) return buf;
    } catch {
      // Fall through to SHA-256 derivation
    }
  }

  const utf8 = Buffer.from(trimmed, "utf8");
  if (utf8.length === 32) return utf8;

  return crypto.createHash("sha256").update(trimmed, "utf8").digest();
}

export function generateMasterKeyHex(): string {
  return crypto.randomBytes(32).toString("hex");
}

function validateKeyVersion(keyVersion: string): string {
  const clean = keyVersion.trim();
  if (!clean || clean.includes(":")) {
    throw new EnvelopeEncryptionError(
      "UNKNOWN_KEY_VERSION",
      `Invalid keyVersion "${keyVersion}" (must be non-empty and contain no ':').`,
    );
  }
  return clean;
}

function buildWrapAad(keyVersion: string, aad?: string): Buffer {
  return Buffer.from(aad ? `wrap:${keyVersion}:${aad}` : `wrap:${keyVersion}`, "utf8");
}

function buildDataAad(keyVersion: string, aad?: string): Buffer {
  return Buffer.from(aad ? `data:${keyVersion}:${aad}` : `data:${keyVersion}`, "utf8");
}

/**
 * Environment / In-memory Master Key Ring provider (`env` provider).
 * Wraps each per-record 32-byte DEK using AES-256-GCM under the versioned KEK.
 */
export class EnvMasterKeyProvider implements KeyWrappingProvider {
  public readonly name = "env";
  private readonly keys = new Map<string, Buffer>();
  private activeVersion: string;

  constructor(options?: { activeVersion?: string; keys?: Record<string, Buffer | string> }) {
    this.activeVersion = options?.activeVersion?.trim() || "v1";
    if (options?.keys) {
      for (const [version, raw] of Object.entries(options.keys)) {
        this.registerKey(version, raw);
      }
    }
  }

  registerKey(keyVersion: string, rawKey: Buffer | string): void {
    const cleanVer = validateKeyVersion(keyVersion);
    this.keys.set(cleanVer, normalizeMasterKey(rawKey));
  }

  setActiveKeyVersion(keyVersion: string): void {
    this.activeVersion = validateKeyVersion(keyVersion);
  }

  getActiveKeyVersion(): string {
    return this.activeVersion;
  }

  hasKeyVersion(keyVersion: string): boolean {
    return this.keys.has(keyVersion);
  }

  listKeyVersions(): string[] {
    return Array.from(this.keys.keys());
  }

  wrapDek(dek: Buffer, options?: { keyVersion?: string; aad?: string }): WrappedDekResult {
    const keyVersion = validateKeyVersion(options?.keyVersion ?? this.activeVersion);
    const kek = this.keys.get(keyVersion);
    if (!kek) {
      throw new EnvelopeEncryptionError(
        "UNKNOWN_KEY_VERSION",
        `Master key version "${keyVersion}" is not configured.`,
      );
    }

    const iv = crypto.randomBytes(ENVELOPE_IV_BYTES);
    const cipher = crypto.createCipheriv(ENVELOPE_CIPHER, kek, iv);
    cipher.setAAD(buildWrapAad(keyVersion, options?.aad));
    const ct = Buffer.concat([cipher.update(dek), cipher.final()]);
    const tag = cipher.getAuthTag();

    const packed = Buffer.concat([iv, tag, ct]).toString("base64url");
    return {
      keyVersion,
      wrappedDek: packed,
      provider: this.name,
    };
  }

  unwrapDek(wrappedDek: string, keyVersion: string, options?: { aad?: string }): Buffer {
    const cleanVer = validateKeyVersion(keyVersion);
    const kek = this.keys.get(cleanVer);
    if (!kek) {
      throw new EnvelopeEncryptionError(
        "UNKNOWN_KEY_VERSION",
        `Master key version "${cleanVer}" is not available for decryption.`,
      );
    }

    let raw: Buffer;
    try {
      raw = Buffer.from(wrappedDek, "base64url");
    } catch {
      throw new EnvelopeEncryptionError("MALFORMED_ENVELOPE", "Invalid wrapped DEK encoding.");
    }

    const minLength = ENVELOPE_IV_BYTES + ENVELOPE_TAG_BYTES + DEK_LENGTH_BYTES;
    if (raw.length < minLength) {
      throw new EnvelopeEncryptionError("MALFORMED_ENVELOPE", "Wrapped DEK payload is truncated.");
    }

    const iv = raw.subarray(0, ENVELOPE_IV_BYTES);
    const tag = raw.subarray(ENVELOPE_IV_BYTES, ENVELOPE_IV_BYTES + ENVELOPE_TAG_BYTES);
    const ct = raw.subarray(ENVELOPE_IV_BYTES + ENVELOPE_TAG_BYTES);

    try {
      const decipher = crypto.createDecipheriv(ENVELOPE_CIPHER, kek, iv);
      decipher.setAAD(buildWrapAad(cleanVer, options?.aad));
      decipher.setAuthTag(tag);
      const dek = Buffer.concat([decipher.update(ct), decipher.final()]);
      if (dek.length !== DEK_LENGTH_BYTES) {
        throw new Error("Invalid unwrapped DEK byte length.");
      }
      return dek;
    } catch {
      throw new EnvelopeEncryptionError(
        "UNWRAP_FAILED",
        `Failed to unwrap DEK for key version "${cleanVer}".`,
      );
    }
  }
}

export interface HttpKmsProviderOptions {
  endpoint: string;
  activeKeyVersion: string;
  authToken?: string;
  fetchFn?: typeof fetch;
}

/**
 * KMS-compatible HTTP key-wrapping provider.
 * Expects `<endpoint>/wrap` and `<endpoint>/unwrap` JSON endpoints returning
 * `{ keyVersion, wrappedDek }` and `{ dekBase64 }` respectively.
 */
export class HttpKmsKeyWrappingProvider implements KeyWrappingProvider {
  public readonly name = "kms";
  private readonly endpoint: string;
  private readonly activeKeyVersion: string;
  private readonly authToken?: string;
  private readonly fetchFn: typeof fetch;

  constructor(options: HttpKmsProviderOptions) {
    this.endpoint = options.endpoint.replace(/\/+$/, "");
    this.activeKeyVersion = validateKeyVersion(options.activeKeyVersion);
    this.authToken = options.authToken;
    this.fetchFn = options.fetchFn ?? globalThis.fetch;
  }

  getActiveKeyVersion(): string {
    return this.activeKeyVersion;
  }

  async wrapDek(
    dek: Buffer,
    options?: { keyVersion?: string; aad?: string },
  ): Promise<WrappedDekResult> {
    const keyVersion = validateKeyVersion(options?.keyVersion ?? this.activeKeyVersion);
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (this.authToken) headers.Authorization = `Bearer ${this.authToken}`;

    let res: Response;
    try {
      res = await this.fetchFn(`${this.endpoint}/wrap`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          keyVersion,
          dekBase64: dek.toString("base64"),
          aad: options?.aad ?? null,
        }),
      });
    } catch {
      throw new EnvelopeEncryptionError("KMS_ERROR", "KMS wrap request failed cleanly.");
    }

    if (!res.ok) {
      throw new EnvelopeEncryptionError(
        "KMS_ERROR",
        `KMS wrap endpoint returned HTTP ${res.status}.`,
      );
    }

    const body = (await res.json().catch(() => ({}))) as {
      keyVersion?: string;
      wrappedDek?: string;
    };
    if (!body.wrappedDek || typeof body.wrappedDek !== "string") {
      throw new EnvelopeEncryptionError("KMS_ERROR", "KMS wrap response missing wrappedDek.");
    }
    return {
      keyVersion: body.keyVersion?.trim() || keyVersion,
      wrappedDek: body.wrappedDek,
      provider: this.name,
    };
  }

  async unwrapDek(
    wrappedDek: string,
    keyVersion: string,
    options?: { aad?: string },
  ): Promise<Buffer> {
    const cleanVer = validateKeyVersion(keyVersion);
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (this.authToken) headers.Authorization = `Bearer ${this.authToken}`;

    let res: Response;
    try {
      res = await this.fetchFn(`${this.endpoint}/unwrap`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          keyVersion: cleanVer,
          wrappedDek,
          aad: options?.aad ?? null,
        }),
      });
    } catch {
      throw new EnvelopeEncryptionError("KMS_ERROR", "KMS unwrap request failed cleanly.");
    }

    if (!res.ok) {
      throw new EnvelopeEncryptionError(
        "UNWRAP_FAILED",
        `KMS unwrap endpoint returned HTTP ${res.status}.`,
      );
    }

    const body = (await res.json().catch(() => ({}))) as { dekBase64?: string };
    if (!body.dekBase64 || typeof body.dekBase64 !== "string") {
      throw new EnvelopeEncryptionError("UNWRAP_FAILED", "KMS unwrap response missing dekBase64.");
    }
    const dek = Buffer.from(body.dekBase64, "base64");
    if (dek.length !== DEK_LENGTH_BYTES) {
      throw new EnvelopeEncryptionError("UNWRAP_FAILED", "KMS returned unexpected DEK length.");
    }
    return dek;
  }
}

/**
 * Loads an `EnvMasterKeyProvider` or `HttpKmsKeyWrappingProvider` from environment variables.
 *
 * Supported env vars:
 * - KMS: `ENCRYPTION_KMS_ENDPOINT`, `ENCRYPTION_KMS_KEY_ID` (or `ENCRYPTION_MASTER_KEY_VERSION`), `ENCRYPTION_KMS_TOKEN`
 * - Env keyring: `ENCRYPTION_MASTER_KEY_VERSION` / `ENCRYPTION_KEY_ID`,
 *   `ENCRYPTION_MASTER_KEYS` / `ENCRYPTION_KEYS` (JSON object or CSV `v1:k1,v2:k2`),
 *   `ENCRYPTION_MASTER_KEY` / `ENCRYPTION_KEY` (plus `_FILE` variants via resolveSecretValue).
 */
export function loadKeyWrappingProviderFromEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): KeyWrappingProvider | null {
  const activeVersion =
    env.ENCRYPTION_MASTER_KEY_VERSION?.trim() ||
    env.ENCRYPTION_KEY_ID?.trim() ||
    env.ENCRYPTION_KMS_KEY_ID?.trim() ||
    "v1";

  const kmsEndpoint = env.ENCRYPTION_KMS_ENDPOINT?.trim();
  if (kmsEndpoint) {
    return new HttpKmsKeyWrappingProvider({
      endpoint: kmsEndpoint,
      activeKeyVersion: activeVersion,
      authToken: resolveSecretValue("ENCRYPTION_KMS_TOKEN", env) ?? env.ENCRYPTION_KMS_TOKEN,
    });
  }

  const provider = new EnvMasterKeyProvider({ activeVersion });

  const primary =
    resolveSecretValue("ENCRYPTION_MASTER_KEY", env) || resolveSecretValue("ENCRYPTION_KEY", env);
  if (primary?.trim()) {
    provider.registerKey(activeVersion, primary);
  }

  const extraRaw =
    resolveSecretValue("ENCRYPTION_MASTER_KEYS", env) ||
    resolveSecretValue("ENCRYPTION_KEYS", env) ||
    env.ENCRYPTION_MASTER_KEYS ||
    env.ENCRYPTION_KEYS;

  if (extraRaw?.trim()) {
    try {
      const parsed = JSON.parse(extraRaw) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        for (const [ver, keyVal] of Object.entries(parsed as Record<string, unknown>)) {
          if (typeof keyVal === "string" && keyVal.trim()) {
            provider.registerKey(ver, keyVal);
          }
        }
      }
    } catch {
      for (const pair of extraRaw.split(",")) {
        const idx = pair.indexOf(":");
        if (idx <= 0) continue;
        const ver = pair.slice(0, idx).trim();
        const keyVal = pair.slice(idx + 1).trim();
        if (ver && keyVal) {
          provider.registerKey(ver, keyVal);
        }
      }
    }
  }

  return provider.listKeyVersions().length > 0 ? provider : null;
}

export interface ParsedEnvelopePayload {
  keyVersion: string;
  wrappedDek: string;
  iv: Buffer;
  tag: Buffer;
  ciphertext: Buffer;
}

export function isEnvelopeEncrypted(value: string | null | undefined): boolean {
  return typeof value === "string" && value.startsWith(ENVELOPE_FORMAT_PREFIX);
}

export function parseEnvelopePayload(value: string): ParsedEnvelopePayload | null {
  if (!isEnvelopeEncrypted(value)) return null;
  // env:v2:<keyVersion>:<wrappedDek>:<iv>:<tag>:<ciphertext>
  const parts = value.split(":");
  if (parts.length !== 7) return null;
  const [, vTag, keyVersion, wrappedDek, ivB64, tagB64, cipherB64] = parts;
  if (vTag !== "v2" || !keyVersion || !wrappedDek || !ivB64 || !tagB64) {
    return null;
  }

  try {
    const iv = Buffer.from(ivB64, "base64url");
    const tag = Buffer.from(tagB64, "base64url");
    const ciphertext = Buffer.from(cipherB64, "base64url");
    if (iv.length !== ENVELOPE_IV_BYTES || tag.length !== ENVELOPE_TAG_BYTES) {
      return null;
    }
    return { keyVersion, wrappedDek, iv, tag, ciphertext };
  } catch {
    return null;
  }
}

export function extractEnvelopeKeyVersion(value: string | null | undefined): string | null {
  if (!value || typeof value !== "string") return null;
  if (isEnvelopeEncrypted(value)) {
    return parseEnvelopePayload(value)?.keyVersion ?? null;
  }
  if (value.startsWith("enc:")) {
    const parts = value.split(":");
    return parts.length === 6 && parts[1] ? parts[1] : null;
  }
  return null;
}

/**
 * Encrypts a sensitive string using a freshly generated 256-bit DEK wrapped by `provider`.
 */
export async function encryptWithEnvelopeAsync(
  plaintext: string,
  provider: KeyWrappingProvider,
  options?: { keyVersion?: string; aad?: string },
): Promise<string> {
  if (isEnvelopeEncrypted(plaintext)) {
    return plaintext;
  }
  const dek = crypto.randomBytes(DEK_LENGTH_BYTES);
  try {
    const wrapped = await provider.wrapDek(dek, {
      keyVersion: options?.keyVersion,
      aad: options?.aad,
    });
    const iv = crypto.randomBytes(ENVELOPE_IV_BYTES);
    const cipher = crypto.createCipheriv(ENVELOPE_CIPHER, dek, iv);
    cipher.setAAD(buildDataAad(wrapped.keyVersion, options?.aad));
    const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${ENVELOPE_FORMAT_PREFIX}${wrapped.keyVersion}:${wrapped.wrappedDek}:${iv.toString("base64url")}:${tag.toString("base64url")}:${ct.toString("base64url")}`;
  } finally {
    dek.fill(0);
  }
}

/**
 * Synchronous convenience helper when using a synchronous provider (such as `EnvMasterKeyProvider`).
 */
export function encryptWithEnvelopeSync(
  plaintext: string,
  provider: EnvMasterKeyProvider,
  options?: { keyVersion?: string; aad?: string },
): string {
  if (isEnvelopeEncrypted(plaintext)) {
    return plaintext;
  }
  const dek = crypto.randomBytes(DEK_LENGTH_BYTES);
  try {
    const wrapped = provider.wrapDek(dek, {
      keyVersion: options?.keyVersion,
      aad: options?.aad,
    });
    const iv = crypto.randomBytes(ENVELOPE_IV_BYTES);
    const cipher = crypto.createCipheriv(ENVELOPE_CIPHER, dek, iv);
    cipher.setAAD(buildDataAad(wrapped.keyVersion, options?.aad));
    const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${ENVELOPE_FORMAT_PREFIX}${wrapped.keyVersion}:${wrapped.wrappedDek}:${iv.toString("base64url")}:${tag.toString("base64url")}:${ct.toString("base64url")}`;
  } finally {
    dek.fill(0);
  }
}

/**
 * Decrypts an `env:v2:...` payload using the record's embedded `keyVersion` and provider.
 */
export async function decryptWithEnvelopeAsync(
  stored: string,
  provider: KeyWrappingProvider,
  options?: { aad?: string },
): Promise<string> {
  const parsed = parseEnvelopePayload(stored);
  if (!parsed) {
    throw new EnvelopeEncryptionError("MALFORMED_ENVELOPE", "Invalid envelope payload format.");
  }

  const dek = await provider.unwrapDek(parsed.wrappedDek, parsed.keyVersion, {
    aad: options?.aad,
  });
  try {
    const decipher = crypto.createDecipheriv(ENVELOPE_CIPHER, dek, parsed.iv);
    decipher.setAAD(buildDataAad(parsed.keyVersion, options?.aad));
    decipher.setAuthTag(parsed.tag);
    const plain = Buffer.concat([decipher.update(parsed.ciphertext), decipher.final()]);
    return plain.toString("utf8");
  } catch {
    throw new EnvelopeEncryptionError(
      "DECRYPT_FAILED",
      `Authenticated payload decryption failed for key version "${parsed.keyVersion}".`,
    );
  } finally {
    dek.fill(0);
  }
}

/**
 * Synchronous decrypt for `EnvMasterKeyProvider` callers (for Prisma hooks & sync getters).
 */
export function decryptWithEnvelopeSync(
  stored: string,
  provider: EnvMasterKeyProvider,
  options?: { aad?: string },
): string {
  const parsed = parseEnvelopePayload(stored);
  if (!parsed) {
    throw new EnvelopeEncryptionError("MALFORMED_ENVELOPE", "Invalid envelope payload format.");
  }

  const dek = provider.unwrapDek(parsed.wrappedDek, parsed.keyVersion, {
    aad: options?.aad,
  });
  try {
    const decipher = crypto.createDecipheriv(ENVELOPE_CIPHER, dek, parsed.iv);
    decipher.setAAD(buildDataAad(parsed.keyVersion, options?.aad));
    decipher.setAuthTag(parsed.tag);
    const plain = Buffer.concat([decipher.update(parsed.ciphertext), decipher.final()]);
    return plain.toString("utf8");
  } catch {
    throw new EnvelopeEncryptionError(
      "DECRYPT_FAILED",
      `Authenticated payload decryption failed for key version "${parsed.keyVersion}".`,
    );
  } finally {
    dek.fill(0);
  }
}

/**
 * Re-wraps a record's DEK from its current key version to `targetKeyVersion` without
 * changing the underlying data key unless payload AAD binds keyVersion (when AAD
 * excludes keyVersion, only the DEK wraps; when data AAD binds keyVersion, we
 * re-authenticate cleanly under the target key version while preserving the same DEK!).
 */
export async function rewrapEnvelopeKeyAsync(
  stored: string,
  provider: KeyWrappingProvider,
  targetKeyVersion: string,
  options?: { aad?: string },
): Promise<string> {
  const parsed = parseEnvelopePayload(stored);
  if (!parsed) {
    throw new EnvelopeEncryptionError("MALFORMED_ENVELOPE", "Cannot re-wrap non-envelope value.");
  }

  const cleanTarget = validateKeyVersion(targetKeyVersion);
  const dek = await provider.unwrapDek(parsed.wrappedDek, parsed.keyVersion, {
    aad: options?.aad,
  });

  try {
    // Authenticate integrity of the existing ciphertext before re-wrapping
    const decipher = crypto.createDecipheriv(ENVELOPE_CIPHER, dek, parsed.iv);
    decipher.setAAD(buildDataAad(parsed.keyVersion, options?.aad));
    decipher.setAuthTag(parsed.tag);
    const plaintextBuf = Buffer.concat([decipher.update(parsed.ciphertext), decipher.final()]);

    // Re-wrap the same DEK with target master key and re-tag ciphertext with new keyVersion AAD
    const wrapped = await provider.wrapDek(dek, {
      keyVersion: cleanTarget,
      aad: options?.aad,
    });
    const newIv = crypto.randomBytes(ENVELOPE_IV_BYTES);
    const cipher = crypto.createCipheriv(ENVELOPE_CIPHER, dek, newIv);
    cipher.setAAD(buildDataAad(wrapped.keyVersion, options?.aad));
    const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
    const tag = cipher.getAuthTag();
    plaintextBuf.fill(0);

    return `${ENVELOPE_FORMAT_PREFIX}${wrapped.keyVersion}:${wrapped.wrappedDek}:${newIv.toString("base64url")}:${tag.toString("base64url")}:${ct.toString("base64url")}`;
  } catch (err) {
    if (err instanceof EnvelopeEncryptionError) throw err;
    throw new EnvelopeEncryptionError(
      "DECRYPT_FAILED",
      `Failed to verify payload integrity while rotating key version "${parsed.keyVersion}".`,
    );
  } finally {
    dek.fill(0);
  }
}
