import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  decryptWithEnvelopeAsync,
  decryptWithEnvelopeSync,
  encryptWithEnvelopeAsync,
  encryptWithEnvelopeSync,
  EnvelopeEncryptionError,
  EnvMasterKeyProvider,
  extractEnvelopeKeyVersion,
  generateMasterKeyHex,
  HttpKmsKeyWrappingProvider,
  isEnvelopeEncrypted,
  loadKeyWrappingProviderFromEnv,
  rewrapEnvelopeKeyAsync,
} from "./envelope-encryption";
import {
  decryptSensitiveFieldSync,
  encryptSensitiveFieldSync,
  rotateSensitiveDataBatch,
} from "./sensitive-columns";
import {
  clearKeyring,
  decryptFinding,
  decryptText,
  encryptFinding,
  encryptText,
  registerEncryptionKey,
} from "./finding-encryption";
import { decryptWebhookUrl, encryptWebhookUrl } from "@/lib/integrations/chat-webhook";
import { runKeyRotationCli } from "../../../scripts/rotate-encryption-keys";

const MASTER_V1 = "1111111111111111111111111111111111111111111111111111111111111111";
const MASTER_V2 = "2222222222222222222222222222222222222222222222222222222222222222";
const WRONG_KEY = "9999999999999999999999999999999999999999999999999999999999999999";

const tempDirs: string[] = [];

beforeEach(() => {
  clearKeyring();
  delete process.env.ENVELOPE_ENCRYPTION_ENABLED;
  delete process.env.ENCRYPTION_MASTER_KEY;
  delete process.env.ENCRYPTION_MASTER_KEYS;
  delete process.env.ENCRYPTION_MASTER_KEY_VERSION;
  delete process.env.ENCRYPTION_KEY;
  delete process.env.ENCRYPTION_KEYS;
  delete process.env.ENCRYPTION_KEY_ID;
  delete process.env.ENCRYPTION_KMS_ENDPOINT;
});

afterEach(async () => {
  clearKeyring();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe("Envelope Encryption & Key Rotation (#3259)", () => {
  it("encrypts sensitive payloads with unique per-record DEKs and reads older key versions seamlessly", () => {
    const provider = new EnvMasterKeyProvider({
      activeVersion: "v1",
      keys: { v1: MASTER_V1, v2: MASTER_V2 },
    });

    const tokenSecret = "gho_secretInstallationToken_9999";
    const encA = encryptWithEnvelopeSync(tokenSecret, provider, { aad: "account:1" });
    const encB = encryptWithEnvelopeSync(tokenSecret, provider, { aad: "account:1" });

    expect(isEnvelopeEncrypted(encA)).toBe(true);
    expect(encA).not.toBe(encB); // Unique DEK + IV per record
    expect(encA).not.toContain(tokenSecret);
    expect(extractEnvelopeKeyVersion(encA)).toBe("v1");
    expect(decryptWithEnvelopeSync(encA, provider, { aad: "account:1" })).toBe(tokenSecret);

    // Rotate active version to v2 for new writes while keeping v1 readable
    provider.setActiveKeyVersion("v2");
    const encV2 = encryptWithEnvelopeSync(
      "https://hooks.slack.com/services/T1/B1/SECRET",
      provider,
      {
        aad: "user:1",
      },
    );
    expect(extractEnvelopeKeyVersion(encV2)).toBe("v2");
    expect(decryptWithEnvelopeSync(encV2, provider, { aad: "user:1" })).toBe(
      "https://hooks.slack.com/services/T1/B1/SECRET",
    );
    // Old v1 record still decrypts cleanly
    expect(decryptWithEnvelopeSync(encA, provider, { aad: "account:1" })).toBe(tokenSecret);
  });

  it("rejects wrong keys, unknown key versions, wrong AAD, and tampered ciphertext without leaking secrets", async () => {
    const providerV1 = new EnvMasterKeyProvider({
      activeVersion: "v1",
      keys: { v1: MASTER_V1 },
    });
    const wrongProvider = new EnvMasterKeyProvider({
      activeVersion: "v1",
      keys: { v1: WRONG_KEY },
    });
    const missingProvider = new EnvMasterKeyProvider({
      activeVersion: "v2",
      keys: { v2: MASTER_V2 },
    });

    const secret = "super_sensitive_webhook_secret_xyz";
    const envelope = await encryptWithEnvelopeAsync(secret, providerV1, {
      aad: "outboundWebhook:1",
    });

    await expect(
      decryptWithEnvelopeAsync(envelope, wrongProvider, { aad: "outboundWebhook:1" }),
    ).rejects.toMatchObject({ name: "EnvelopeEncryptionError", code: "UNWRAP_FAILED" });

    await expect(
      decryptWithEnvelopeAsync(envelope, missingProvider, { aad: "outboundWebhook:1" }),
    ).rejects.toMatchObject({ name: "EnvelopeEncryptionError", code: "UNKNOWN_KEY_VERSION" });

    try {
      await decryptWithEnvelopeAsync(envelope, providerV1, { aad: "outboundWebhook:2" });
      throw new Error("Expected AAD mismatch failure");
    } catch (err) {
      expect(err).toBeInstanceOf(EnvelopeEncryptionError);
      expect(String(err)).not.toContain(secret);
    }

    // Tamper ciphertext byte
    const parts = envelope.split(":");
    parts[6] = Buffer.from("tampered-cipher-bytes").toString("base64url");
    await expect(
      decryptWithEnvelopeAsync(parts.join(":"), providerV1, { aad: "outboundWebhook:1" }),
    ).rejects.toMatchObject({ name: "EnvelopeEncryptionError", code: "DECRYPT_FAILED" });
  });

  it("supports KMS-compatible key wrapping providers and re-wraps DEKs across versions", async () => {
    const kmsKeys: Record<string, Buffer> = {
      "kms-v1": Buffer.from(MASTER_V1, "hex"),
      "kms-v2": Buffer.from(MASTER_V2, "hex"),
    };

    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body || "{}")) as {
        keyVersion: string;
        dekBase64?: string;
        wrappedDek?: string;
      };
      const kek = kmsKeys[body.keyVersion];
      if (!kek) return new Response(null, { status: 404 });

      if (url.endsWith("/wrap")) {
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv("aes-256-gcm", kek, iv);
        const ct = Buffer.concat([
          cipher.update(Buffer.from(body.dekBase64!, "base64")),
          cipher.final(),
        ]);
        const tag = cipher.getAuthTag();
        return new Response(
          JSON.stringify({
            keyVersion: body.keyVersion,
            wrappedDek: Buffer.concat([iv, tag, ct]).toString("base64url"),
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      const raw = Buffer.from(body.wrappedDek!, "base64url");
      const decipher = crypto.createDecipheriv("aes-256-gcm", kek, raw.subarray(0, 12));
      decipher.setAuthTag(raw.subarray(12, 28));
      const dek = Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]);
      return new Response(JSON.stringify({ dekBase64: dek.toString("base64") }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    const kmsProvider = new HttpKmsKeyWrappingProvider({
      endpoint: "https://kms.internal.local/v1",
      activeKeyVersion: "kms-v1",
      fetchFn: fetchMock as unknown as typeof fetch,
    });

    const enc = await encryptWithEnvelopeAsync("const apiKey = 'sk_live_secret';", kmsProvider);
    expect(extractEnvelopeKeyVersion(enc)).toBe("kms-v1");
    expect(await decryptWithEnvelopeAsync(enc, kmsProvider)).toBe(
      "const apiKey = 'sk_live_secret';",
    );

    const rewrapped = await rewrapEnvelopeKeyAsync(enc, kmsProvider, "kms-v2");
    expect(extractEnvelopeKeyVersion(rewrapped)).toBe("kms-v2");
    expect(await decryptWithEnvelopeAsync(rewrapped, kmsProvider)).toBe(
      "const apiKey = 'sk_live_secret';",
    );
  });

  it("rotates tokens, webhooks, and snippets in batches and resumes cleanly after failure", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "sf-rot-"));
    tempDirs.push(tmpDir);
    const stateFile = path.join(tmpDir, "rotation-state.json");

    process.env.ENVELOPE_ENCRYPTION_ENABLED = "true";
    process.env.ENCRYPTION_MASTER_KEY_VERSION = "v2";
    process.env.ENCRYPTION_MASTER_KEYS = JSON.stringify({ v1: MASTER_V1, v2: MASTER_V2 });
    process.env.ENCRYPTION_KEY = MASTER_V1;
    registerEncryptionKey("v1", MASTER_V1);

    const providerV1 = new EnvMasterKeyProvider({ activeVersion: "v1", keys: { v1: MASTER_V1 } });

    const accounts = [
      {
        provider: "github",
        providerAccountId: "acc-1",
        access_token: encryptWithEnvelopeSync("gho_token_1", providerV1),
        refresh_token: null,
        id_token: null,
      },
    ];
    const users = [
      {
        id: "u-1",
        slackWebhookUrl: "https://hooks.slack.com/services/T1/B1/PLAIN",
        chatWebhookUrl: null,
        teamsWebhookUrl: null,
      },
      {
        id: "u-2",
        slackWebhookUrl: encryptText("https://hooks.slack.com/services/T2/B2/LEGACY", {
          keyId: "v1",
        }),
        chatWebhookUrl: null,
        teamsWebhookUrl: null,
      },
    ];
    const findings = [
      {
        id: "f-1",
        codeSnippet: encryptText("const s1 = 'secret_1';", { keyId: "v1" }),
        explanation: "Secret in code",
        encryptionKeyId: "v1",
      },
      {
        id: "f-2",
        codeSnippet: "plaintext_snippet_2",
        explanation: null,
        encryptionKeyId: null,
      },
      {
        id: "f-3",
        codeSnippet: encryptWithEnvelopeSync("snippet_3_v1", providerV1),
        explanation: null,
        encryptionKeyId: "v1",
      },
    ];

    let failOnFindingUpdateCount = 0;
    const mockDb = {
      account: {
        findMany: vi.fn(async ({ where }: any) => {
          return accounts.filter((a) => !where?.OR && !where?.provider);
        }),
        update: vi.fn(async ({ where, data }: any) => {
          const row = accounts.find(
            (a) =>
              a.provider === where.provider_providerAccountId.provider &&
              a.providerAccountId === where.provider_providerAccountId.providerAccountId,
          );
          if (row) Object.assign(row, data);
        }),
      },
      user: {
        findMany: vi.fn(async ({ where, take }: any) => {
          const filtered = users.filter((u) => !where?.id?.gt || u.id > where.id.gt);
          return filtered.slice(0, take);
        }),
        update: vi.fn(async ({ where, data }: any) => {
          const row = users.find((u) => u.id === where.id);
          if (row) Object.assign(row, data);
        }),
      },
      chatAlertChannel: { findMany: vi.fn(async () => []) },
      outboundWebhook: { findMany: vi.fn(async () => []) },
      organizationSsoConfig: { findMany: vi.fn(async () => []) },
      finding: {
        findMany: vi.fn(async ({ where, take }: any) => {
          const filtered = findings.filter((f) => !where?.id?.gt || f.id > where.id.gt);
          return filtered.slice(0, take);
        }),
        update: vi.fn(async ({ where, data }: any) => {
          failOnFindingUpdateCount += 1;
          if (failOnFindingUpdateCount === 3) {
            throw new Error("Transient DB failure during finding rotation");
          }
          const row = findings.find((f) => f.id === where.id);
          if (row) Object.assign(row, data);
        }),
      },
    };

    // First run interrupts on f-3 in finding batch #2
    await expect(
      runKeyRotationCli(
        {
          targetKeyVersion: "v2",
          batchSize: 2,
          stateFilePath: stateFile,
          dryRun: false,
          generateMasterKey: false,
          help: false,
        },
        mockDb as any,
      ),
    ).rejects.toThrow("Transient DB failure");

    const savedRaw = JSON.parse(await fs.readFile(stateFile, "utf8")) as {
      currentModel: string;
      completedModels: string[];
      cursor: { id?: string };
      totalRotated: number;
    };
    expect(savedRaw.completedModels).toContain("account");
    expect(savedRaw.completedModels).toContain("user");
    expect(savedRaw.currentModel).toBe("finding");
    expect(savedRaw.cursor.id).toBe("f-2");

    // Resume from checkpoint without re-processing completed models/batches
    const finalState = await rotateSensitiveDataBatch(mockDb, {
      targetKeyVersion: "v2",
      batchSize: 2,
      stateFilePath: stateFile,
      legacyDecryptFn: (val, model) =>
        model === "finding" ? (decryptText(val) ?? val) : decryptWebhookUrl(val),
    });

    expect(finalState.completedModels).toContain("finding");
    expect(finalState.totalFailed).toBe(0);
    // Verify account, user, and finding all rotated cleanly to v2
    expect(extractEnvelopeKeyVersion(accounts[0]!.access_token!)).toBe("v2");
    expect(extractEnvelopeKeyVersion(users[0]!.slackWebhookUrl!)).toBe("v2");
    expect(extractEnvelopeKeyVersion(users[1]!.slackWebhookUrl!)).toBe("v2");
    expect(findings[2]!.encryptionKeyId).toBe("v2");
    expect(extractEnvelopeKeyVersion(findings[2]!.codeSnippet!)).toBe("v2");

    const providerV2 = loadKeyWrappingProviderFromEnv() as EnvMasterKeyProvider;
    expect(decryptWithEnvelopeSync(accounts[0]!.access_token!, providerV2)).toBe("gho_token_1");
    expect(decryptWithEnvelopeSync(users[1]!.slackWebhookUrl!, providerV2)).toBe(
      "https://hooks.slack.com/services/T2/B2/LEGACY",
    );
    expect(decryptWithEnvelopeSync(findings[2]!.codeSnippet!, providerV2)).toBe("snippet_3_v1");

    // Verify encryptFinding + decryptFinding round trip under envelope mode
    const envFinding = encryptFinding(
      {
        id: "f-env-rt",
        codeSnippet: "const secret = 'tok_123';",
        explanation: "Hardcoded secret",
      },
      { force: true },
    );
    expect(envFinding.encryptionKeyId).toBe("v2");
    expect(isEnvelopeEncrypted(envFinding.codeSnippet)).toBe(true);
    const decryptedFinding = decryptFinding(envFinding);
    expect(decryptedFinding.codeSnippet).toBe("const secret = 'tok_123';");
    expect(decryptedFinding.explanation).toBe("Hardcoded secret");

    // Test generateMasterKeyHex helper & transparent env encryption helpers
    expect(generateMasterKeyHex()).toHaveLength(64);
    const encHook = encryptWebhookUrl("https://hooks.slack.com/services/T9/B9/X");
    expect(isEnvelopeEncrypted(encHook)).toBe(true);
    expect(decryptWebhookUrl(encHook)).toBe("https://hooks.slack.com/services/T9/B9/X");
    const encCol = encryptSensitiveFieldSync("ghr_refresh_123");
    expect(isEnvelopeEncrypted(encCol)).toBe(true);
    expect(decryptSensitiveFieldSync(encCol)).toBe("ghr_refresh_123");
  });
});
