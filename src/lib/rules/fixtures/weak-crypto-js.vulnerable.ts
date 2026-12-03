import crypto from "node:crypto";

export function hashUserPassword(password: string) {
  return crypto.createHash("md5").update(password).digest("hex");
}

export function signWebhookSha1(payload: string, secret: string) {
  return crypto.createHmac("sha1", secret).update(payload).digest("hex");
}

export function encryptWithEcb(key: Buffer, plaintext: string) {
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
  return Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
}

export function encryptWithStaticIv(key: Buffer, plaintext: string) {
  const iv = Buffer.alloc(16, 0);
  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
}

export function generatePasswordResetToken() {
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}

export function createLegacyRsaKeys() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 1024,
  });
}
