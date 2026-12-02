import crypto from "node:crypto";

export function computeEtag(body: string) {
  return crypto.createHash("md5").update(body).digest("hex");
}

export function hashPasswordStrong(password: string, salt: Buffer) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

export function encryptAesGcm(key: Buffer, plaintext: string) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([iv, cipher.update(plaintext, "utf8"), cipher.final(), cipher.getAuthTag()]);
}

export function shuffleUiItems<T>(items: T[]): T[] {
  return [...items].sort(() => Math.random() - 0.5);
}

export function generateSessionToken() {
  return crypto.randomBytes(32).toString("hex");
}

export function createStrongRsaKeys() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
}
