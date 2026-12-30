/**
 * Sensitive Column Envelope Encryption & Resumable Batch Key Rotation (#3259)
 *
 * Covers the three sensitive at-rest categories:
 *  1. Installation / OAuth & SSO tokens (`Account.access_token`, `Account.refresh_token`,
 *     `Account.id_token`, `OrganizationSsoConfig.encryptedClientSecret`)
 *  2. Notification webhooks & signing secrets (`User.slackWebhookUrl`, `User.chatWebhookUrl`,
 *     `User.teamsWebhookUrl`, `ChatAlertChannel.encryptedUrl`, `OutboundWebhook.secret`)
 *  3. Stored snippets & explanations (`Finding.codeSnippet`, `Finding.explanation`, `Finding.encryptionKeyId`)
 *
 * Rotation re-wraps DEKs in resumable keyset-paginated batches so large databases
 * can rotate keys online with zero downtime and resume cleanly after interruption.
 */

import fs from "node:fs/promises";
import { logger } from "@/lib/logger";
import {
  decryptWithEnvelopeAsync,
  decryptWithEnvelopeSync,
  encryptWithEnvelopeAsync,
  encryptWithEnvelopeSync,
  EnvMasterKeyProvider,
  extractEnvelopeKeyVersion,
  isEnvelopeEncrypted,
  loadKeyWrappingProviderFromEnv,
  rewrapEnvelopeKeyAsync,
  type KeyWrappingProvider,
} from "./envelope-encryption";

export const SENSITIVE_ROTATION_MODELS = [
  "account",
  "user",
  "chatAlertChannel",
  "outboundWebhook",
  "organizationSsoConfig",
  "finding",
] as const;

export type SensitiveRotationModel = (typeof SENSITIVE_ROTATION_MODELS)[number];

export interface RotationCheckpointCursor {
  id?: string;
  provider?: string;
  providerAccountId?: string;
}

export interface RotationFailureRecord {
  model: SensitiveRotationModel;
  recordId: string;
  reason: string;
}

export interface RotationResumeState {
  version: 1;
  targetKeyVersion: string;
  currentModel: SensitiveRotationModel | null;
  cursor: RotationCheckpointCursor | null;
  completedModels: SensitiveRotationModel[];
  totalScanned: number;
  totalRotated: number;
  totalSkipped: number;
  totalFailed: number;
  failedRecords: RotationFailureRecord[];
  updatedAt: string;
}

export interface RotateSensitiveDataOptions {
  batchSize?: number;
  targetKeyVersion?: string;
  models?: readonly SensitiveRotationModel[];
  dryRun?: boolean;
  provider?: KeyWrappingProvider;
  /** Optional explicit fallback for decrypting legacy `enc:<keyId>:aes-256-gcm:...` rows. */
  legacyDecryptFn?: (stored: string, model: SensitiveRotationModel, field: string) => string;
  initialState?: RotationResumeState | null;
  stateFilePath?: string;
  onBatchComplete?: (state: RotationResumeState) => Promise<void> | void;
}

export function isSensitiveEnvelopeEncryptionEnabled(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  if (env.ENVELOPE_ENCRYPTION_ENABLED === "false" || env.ENVELOPE_ENCRYPTION_ENABLED === "0") {
    return false;
  }
  if (env.ENVELOPE_ENCRYPTION_ENABLED === "true" || env.ENVELOPE_ENCRYPTION_ENABLED === "1") {
    return true;
  }
  return Boolean(
    env.ENCRYPTION_MASTER_KEY?.trim() ||
    env.ENCRYPTION_MASTER_KEY_FILE?.trim() ||
    env.ENCRYPTION_MASTER_KEYS?.trim() ||
    env.ENCRYPTION_KMS_ENDPOINT?.trim(),
  );
}

/**
 * Encrypts a sensitive string with an envelope when envelope encryption is active.
 * Sync path for Prisma write hooks using EnvMasterKeyProvider.
 */
export function encryptSensitiveFieldSync(
  value: string | null | undefined,
  options: {
    aad?: string;
    provider?: EnvMasterKeyProvider | null;
    env?: Readonly<Record<string, string | undefined>>;
  } = {},
): string | null {
  if (value === null || value === undefined || value === "") return value ?? null;
  if (isEnvelopeEncrypted(value)) return value;

  const env = options.env ?? process.env;
  if (!options.provider && !isSensitiveEnvelopeEncryptionEnabled(env)) {
    return value;
  }

  const provider =
    options.provider ?? (loadKeyWrappingProviderFromEnv(env) as EnvMasterKeyProvider | null);
  if (!provider || !(provider instanceof EnvMasterKeyProvider)) {
    return value;
  }

  return encryptWithEnvelopeSync(value, provider, { aad: options.aad });
}

/**
 * Decrypts a stored sensitive value transparently (`env:v2:...`, legacy `enc:`, or plaintext).
 */
export function decryptSensitiveFieldSync(
  value: string | null | undefined,
  options: {
    aad?: string;
    provider?: EnvMasterKeyProvider | null;
    legacyDecrypt?: (val: string) => string | null;
    env?: Readonly<Record<string, string | undefined>>;
  } = {},
): string | null {
  if (value === null || value === undefined || value === "") return value ?? null;

  if (isEnvelopeEncrypted(value)) {
    const provider =
      options.provider ??
      (loadKeyWrappingProviderFromEnv(options.env ?? process.env) as EnvMasterKeyProvider | null);
    if (!provider || !(provider instanceof EnvMasterKeyProvider)) {
      throw new Error(
        `Cannot decrypt envelope key version "${extractEnvelopeKeyVersion(value) ?? "unknown"}": master key provider is not configured.`,
      );
    }
    return decryptWithEnvelopeSync(value, provider, { aad: options.aad });
  }

  if (value.startsWith("enc:") && options.legacyDecrypt) {
    return options.legacyDecrypt(value);
  }

  return value;
}

export async function loadRotationStateFile(filePath: string): Promise<RotationResumeState | null> {
  try {
    const raw = await fs.readFile(filePath, "utf8");
    const parsed = JSON.parse(raw) as RotationResumeState;
    if (parsed && parsed.version === 1) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

export async function saveRotationStateFile(
  filePath: string,
  state: RotationResumeState,
): Promise<void> {
  await fs.writeFile(filePath, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
}

interface ModelSpec {
  model: SensitiveRotationModel;
  fields: readonly string[];
  hasKeyVersionColumn?: boolean;
  compositeKey?: boolean;
}

const MODEL_SPECS: Record<SensitiveRotationModel, ModelSpec> = {
  account: {
    model: "account",
    fields: ["access_token", "refresh_token", "id_token"],
    compositeKey: true,
  },
  user: {
    model: "user",
    fields: ["slackWebhookUrl", "chatWebhookUrl", "teamsWebhookUrl"],
  },
  chatAlertChannel: {
    model: "chatAlertChannel",
    fields: ["encryptedUrl"],
  },
  outboundWebhook: {
    model: "outboundWebhook",
    fields: ["secret"],
  },
  organizationSsoConfig: {
    model: "organizationSsoConfig",
    fields: ["encryptedClientSecret"],
  },
  finding: {
    model: "finding",
    fields: ["codeSnippet", "explanation"],
    hasKeyVersionColumn: true,
  },
};

function recordIdentifier(row: Record<string, unknown>, spec: ModelSpec): string {
  if (spec.compositeKey) {
    return `${String(row.provider)}:${String(row.providerAccountId)}`;
  }
  return String(row.id);
}

function buildCursorWhere(
  cursor: RotationCheckpointCursor | null,
  spec: ModelSpec,
): Record<string, unknown> | undefined {
  if (!cursor) return undefined;
  if (spec.compositeKey && cursor.provider && cursor.providerAccountId) {
    return {
      OR: [
        { provider: { gt: cursor.provider } },
        {
          AND: [
            { provider: cursor.provider },
            { providerAccountId: { gt: cursor.providerAccountId } },
          ],
        },
      ],
    };
  }
  if (cursor.id) {
    return { id: { gt: cursor.id } };
  }
  return undefined;
}

function extractCursor(row: Record<string, unknown>, spec: ModelSpec): RotationCheckpointCursor {
  if (spec.compositeKey) {
    return {
      provider: String(row.provider),
      providerAccountId: String(row.providerAccountId),
    };
  }
  return { id: String(row.id) };
}

function buildUpdateWhere(row: Record<string, unknown>, spec: ModelSpec): Record<string, unknown> {
  if (spec.compositeKey) {
    return {
      provider_providerAccountId: {
        provider: String(row.provider),
        providerAccountId: String(row.providerAccountId),
      },
    };
  }
  return { id: String(row.id) };
}

async function rotateSingleField(
  rawValue: string,
  provider: KeyWrappingProvider,
  targetKeyVersion: string,
  aad?: string,
  legacyDecrypt?: () => string,
): Promise<{ changed: boolean; value: string }> {
  if (isEnvelopeEncrypted(rawValue)) {
    const currentVersion = extractEnvelopeKeyVersion(rawValue);
    if (currentVersion === targetKeyVersion) {
      return { changed: false, value: rawValue };
    }
    const rewrapped = await rewrapEnvelopeKeyAsync(rawValue, provider, targetKeyVersion, { aad });
    return { changed: true, value: rewrapped };
  }

  let plaintext = rawValue;
  if (rawValue.startsWith("enc:") && legacyDecrypt) {
    plaintext = legacyDecrypt();
  }

  const encrypted = await encryptWithEnvelopeAsync(plaintext, provider, {
    keyVersion: targetKeyVersion,
    aad,
  });
  return { changed: true, value: encrypted };
}

/**
 * Re-wraps encrypted DEKs (and migrates plaintext or legacy `enc:` fields into `env:v2:...`)
 * across sensitive database models in keyset-paginated batches with checkpoint resume support.
 */
export async function rotateSensitiveDataBatch(
  dbClient: any,
  options: RotateSensitiveDataOptions = {},
): Promise<RotationResumeState> {
  const provider = options.provider ?? loadKeyWrappingProviderFromEnv();
  if (!provider) {
    throw new Error(
      "No master key or KMS provider configured. Set ENCRYPTION_MASTER_KEY / ENCRYPTION_MASTER_KEYS or ENCRYPTION_KMS_ENDPOINT.",
    );
  }

  const activeVersion = await provider.getActiveKeyVersion();
  const targetKeyVersion = options.targetKeyVersion?.trim() || activeVersion;
  const batchSize = Math.max(1, options.batchSize ?? 100);
  const modelsToProcess = options.models?.length
    ? [...options.models]
    : [...SENSITIVE_ROTATION_MODELS];
  const dryRun = Boolean(options.dryRun);

  const fileState =
    !options.initialState && options.stateFilePath
      ? await loadRotationStateFile(options.stateFilePath)
      : null;
  const resumeFrom = options.initialState ?? fileState;

  const state: RotationResumeState =
    resumeFrom && resumeFrom.targetKeyVersion === targetKeyVersion
      ? {
          ...resumeFrom,
          completedModels: [...resumeFrom.completedModels],
          failedRecords: [...resumeFrom.failedRecords],
          updatedAt: new Date().toISOString(),
        }
      : {
          version: 1,
          targetKeyVersion,
          currentModel: null,
          cursor: null,
          completedModels: [],
          totalScanned: 0,
          totalRotated: 0,
          totalSkipped: 0,
          totalFailed: 0,
          failedRecords: [],
          updatedAt: new Date().toISOString(),
        };

  const persistProgress = async () => {
    state.updatedAt = new Date().toISOString();
    if (options.stateFilePath && !dryRun) {
      await saveRotationStateFile(options.stateFilePath, state);
    }
    if (options.onBatchComplete) {
      await options.onBatchComplete({
        ...state,
        completedModels: [...state.completedModels],
        failedRecords: [...state.failedRecords],
      });
    }
  };

  for (const modelName of modelsToProcess) {
    if (state.completedModels.includes(modelName)) {
      continue;
    }

    const delegate = dbClient?.[modelName];
    if (!delegate || typeof delegate.findMany !== "function") {
      state.completedModels.push(modelName);
      state.currentModel = null;
      state.cursor = null;
      await persistProgress();
      continue;
    }

    const spec = MODEL_SPECS[modelName];
    let cursor: RotationCheckpointCursor | null =
      state.currentModel === modelName ? state.cursor : null;
    state.currentModel = modelName;

    const select: Record<string, boolean> = spec.compositeKey
      ? { provider: true, providerAccountId: true }
      : { id: true };
    for (const f of spec.fields) {
      select[f] = true;
    }
    if (spec.hasKeyVersionColumn) {
      select.encryptionKeyId = true;
    }

    const orderBy = spec.compositeKey
      ? [{ provider: "asc" }, { providerAccountId: "asc" }]
      : [{ id: "asc" }];

    while (true) {
      const where = buildCursorWhere(cursor, spec);
      const rows = (await delegate.findMany({
        take: batchSize,
        ...(where ? { where } : {}),
        orderBy,
        select,
      })) as Array<Record<string, unknown>>;

      if (!rows || rows.length === 0) {
        break;
      }

      for (const row of rows) {
        state.totalScanned += 1;
        const recId = recordIdentifier(row, spec);
        const updateData: Record<string, unknown> = {};
        let rowFailed = false;

        for (const field of spec.fields) {
          const val = row[field];
          if (typeof val !== "string" || val === "") {
            continue;
          }

          try {
            const legacyDecrypt = options.legacyDecryptFn
              ? () => options.legacyDecryptFn!(val, modelName, field)
              : undefined;
            const rotated = await rotateSingleField(
              val,
              provider,
              targetKeyVersion,
              undefined,
              legacyDecrypt,
            );
            if (rotated.changed) {
              updateData[field] = rotated.value;
            }
          } catch (err) {
            rowFailed = true;
            state.totalFailed += 1;
            const safeReason =
              err instanceof Error ? err.name || "ROTATION_FAILED" : "ROTATION_FAILED";
            state.failedRecords.push({
              model: modelName,
              recordId: recId,
              reason: safeReason,
            });
            // Never log sensitive field values or key material
            logger.error("[SensitiveRotation] Failed to rotate record field", {
              model: modelName,
              field,
              recordId: recId,
              reason: safeReason,
            });
            break;
          }
        }

        if (rowFailed) {
          continue;
        }

        const keysToUpdate = Object.keys(updateData);
        if (keysToUpdate.length > 0) {
          if (spec.hasKeyVersionColumn) {
            updateData.encryptionKeyId = targetKeyVersion;
          }
          if (!dryRun) {
            await delegate.update({
              where: buildUpdateWhere(row, spec),
              data: updateData,
            });
          }
          state.totalRotated += 1;
        } else {
          state.totalSkipped += 1;
        }
      }

      cursor = extractCursor(rows[rows.length - 1]!, spec);
      state.cursor = cursor;
      await persistProgress();

      if (rows.length < batchSize) {
        break;
      }
    }

    state.completedModels.push(modelName);
    state.currentModel = null;
    state.cursor = null;
    await persistProgress();
  }

  return state;
}

export async function decryptEnvelopeOrLegacyAsync(
  stored: string | null | undefined,
  options: {
    provider?: KeyWrappingProvider | null;
    aad?: string;
    legacyDecrypt?: (val: string) => string | null;
  } = {},
): Promise<string | null> {
  if (stored === null || stored === undefined || stored === "") return stored ?? null;
  if (isEnvelopeEncrypted(stored)) {
    const provider = options.provider ?? loadKeyWrappingProviderFromEnv();
    if (!provider) {
      throw new Error("No master key or KMS provider configured to decrypt envelope record.");
    }
    return decryptWithEnvelopeAsync(stored, provider, { aad: options.aad });
  }
  if (stored.startsWith("enc:") && options.legacyDecrypt) {
    return options.legacyDecrypt(stored);
  }
  return stored;
}
