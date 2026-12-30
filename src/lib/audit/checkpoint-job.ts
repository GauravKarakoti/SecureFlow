/**
 * Periodic Signed Audit Chain Checkpoint Publisher & External Anchor (#3260)
 *
 * Periodically snapshots the database AuditLog chain head (`chainHead`,
 * `entryCount`, `timestamp`), signs it with the configured rotating key,
 * and publishes the signed checkpoint outside PostgreSQL (external file store,
 * GitHub Release asset, or external HTTP append-only log).
 */

import fs from "node:fs/promises";
import path from "node:path";
import prisma from "@/lib/prisma";
import { logger } from "@/lib/logger";
import { AUDIT_LOG_GENESIS_HASH } from "./hash-utils";
import {
  loadAuditCheckpointSignerFromEnv,
  parseAuditPublicKeySet,
  signAuditChainCheckpoint,
  type AuditCheckpointSignerConfig,
  type AuditPublicKeyEntry,
  type SignedAuditChainCheckpoint,
} from "./signed-checkpoints";

export const DEFAULT_AUDIT_CHECKPOINT_INTERVAL_MS = 60 * 60 * 1000; // 1 hour

export interface AuditChainSnapshot {
  chainHead: string;
  entryCount: number;
  firstEntryTimestamp: string | null;
  lastEntryTimestamp: string | null;
}

export interface AuditCheckpointSinkConfig {
  /** Directory path to persist checkpoints.jsonl, per-checkpoint JSON, and public-keys.json. */
  storeDir?: string;
  /** Optional external HTTPS endpoint to POST signed checkpoints to. */
  externalUrl?: string;
  /** Optional bearer token for the external HTTPS store. */
  externalBearerToken?: string;
  /** Optional GitHub repo (`owner/repo`) for publishing checkpoints as Release assets. */
  githubRepo?: string;
  /** Optional GitHub release tag (default `audit-checkpoints`). */
  githubTag?: string;
  /** Optional GitHub token for release asset uploads. */
  githubToken?: string;
  /** Optional GitHub API base URL override (default `https://api.github.com`). */
  githubApiBaseUrl?: string;
}

export interface PublishCheckpointResult {
  storeFiles?: string[];
  externalStatus?: number;
  githubAssetUrl?: string;
}

export interface AuditChainDbClient {
  auditLog: {
    count: (args: { where: Record<string, unknown> }) => Promise<number>;
    findFirst: (args: Record<string, unknown>) => Promise<{
      entryHash?: string | null;
      timestamp?: Date | string;
    } | null>;
  };
}

/**
 * Snapshots the current chained AuditLog state (`entryCount` & `chainHead`).
 */
export async function snapshotAuditChainHead(
  dbClient: AuditChainDbClient = prisma as unknown as AuditChainDbClient,
): Promise<AuditChainSnapshot> {
  const [entryCount, latestRow, earliestRow] = await Promise.all([
    dbClient.auditLog.count({
      where: { entryHash: { not: null } },
    }),
    dbClient.auditLog.findFirst({
      where: { entryHash: { not: null } },
      orderBy: [{ timestamp: "desc" }, { id: "desc" }],
      select: { entryHash: true, timestamp: true },
    }),
    dbClient.auditLog.findFirst({
      where: { entryHash: { not: null } },
      orderBy: [{ timestamp: "asc" }, { id: "asc" }],
      select: { timestamp: true },
    }),
  ]);

  return {
    chainHead: latestRow?.entryHash || AUDIT_LOG_GENESIS_HASH,
    entryCount: Number.isFinite(entryCount) ? entryCount : 0,
    firstEntryTimestamp: earliestRow?.timestamp
      ? new Date(earliestRow.timestamp).toISOString()
      : null,
    lastEntryTimestamp: latestRow?.timestamp ? new Date(latestRow.timestamp).toISOString() : null,
  };
}

/**
 * Reads the most recent signed checkpoint persisted in `storeDir/checkpoints.jsonl`, if present.
 */
async function readLastLocalCheckpoint(
  storeDir: string,
): Promise<SignedAuditChainCheckpoint | null> {
  try {
    const jsonlPath = path.join(storeDir, "checkpoints.jsonl");
    const content = await fs.readFile(jsonlPath, "utf8");
    const lines = content
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length === 0) return null;
    return JSON.parse(lines[lines.length - 1]!) as SignedAuditChainCheckpoint;
  } catch {
    return null;
  }
}

/**
 * Upserts the signer's public key into `<storeDir>/public-keys.json` while preserving
 * previously rotated keys so auditors can verify historical checkpoints offline.
 */
async function syncPublicKeyBundle(
  storeDir: string,
  signer: AuditCheckpointSignerConfig,
): Promise<string | null> {
  if (!signer.publicKeyPem) return null;
  const keysPath = path.join(storeDir, "public-keys.json");
  let existing: AuditPublicKeyEntry[] = [];
  try {
    const raw = await fs.readFile(keysPath, "utf8");
    existing = parseAuditPublicKeySet(raw);
  } catch {
    existing = [];
  }

  const nowIso = new Date().toISOString();
  const updated: AuditPublicKeyEntry[] = existing.map((k) =>
    k.keyId !== signer.keyId && k.status === "active"
      ? { ...k, status: "retired", retiredAt: k.retiredAt ?? nowIso }
      : k,
  );

  const idx = updated.findIndex((k) => k.keyId === signer.keyId);
  if (idx >= 0) {
    updated[idx] = {
      ...updated[idx]!,
      publicKeyPem: signer.publicKeyPem,
      status: updated[idx]!.status === "revoked" ? "revoked" : "active",
    };
  } else {
    updated.push({
      keyId: signer.keyId,
      publicKeyPem: signer.publicKeyPem,
      status: "active",
      createdAt: nowIso,
    });
  }

  await fs.writeFile(keysPath, `${JSON.stringify({ keys: updated }, null, 2)}\n`, "utf8");
  return keysPath;
}

/**
 * Publishes a signed checkpoint to configured external destinations.
 */
export async function publishAuditCheckpoint(
  checkpoint: SignedAuditChainCheckpoint,
  sinks: AuditCheckpointSinkConfig,
  deps: {
    signer?: AuditCheckpointSignerConfig;
    fetchFn?: typeof fetch;
  } = {},
): Promise<PublishCheckpointResult> {
  const result: PublishCheckpointResult = {};
  const fetchFn = deps.fetchFn ?? globalThis.fetch;

  if (sinks.storeDir) {
    await fs.mkdir(sinks.storeDir, { recursive: true });
    const jsonlPath = path.join(sinks.storeDir, "checkpoints.jsonl");
    const snapshotPath = path.join(sinks.storeDir, `${checkpoint.checkpointId}.json`);
    await fs.appendFile(jsonlPath, `${JSON.stringify(checkpoint)}\n`, "utf8");
    await fs.writeFile(snapshotPath, `${JSON.stringify(checkpoint, null, 2)}\n`, "utf8");
    result.storeFiles = [jsonlPath, snapshotPath];

    if (deps.signer) {
      const keysPath = await syncPublicKeyBundle(sinks.storeDir, deps.signer);
      if (keysPath) {
        result.storeFiles.push(keysPath);
      }
    }
  }

  if (sinks.externalUrl) {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (sinks.externalBearerToken) {
      headers.Authorization = `Bearer ${sinks.externalBearerToken}`;
    }
    const resp = await fetchFn(sinks.externalUrl, {
      method: "POST",
      headers,
      body: JSON.stringify(checkpoint),
    });
    if (!resp.ok) {
      throw new Error(`External checkpoint store returned HTTP ${resp.status}`);
    }
    result.externalStatus = resp.status;
  }

  if (sinks.githubRepo && sinks.githubToken) {
    const [owner, repo] = sinks.githubRepo.split("/");
    if (!owner || !repo) {
      throw new Error(`Invalid githubRepo "${sinks.githubRepo}"; expected "owner/repo".`);
    }
    const tag = sinks.githubTag?.trim() || "audit-checkpoints";
    const apiBase = (sinks.githubApiBaseUrl || "https://api.github.com").replace(/\/+$/, "");
    const authHeaders = {
      Authorization: `Bearer ${sinks.githubToken}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    };

    let releaseRes = await fetchFn(
      `${apiBase}/repos/${owner}/${repo}/releases/tags/${encodeURIComponent(tag)}`,
      {
        headers: authHeaders,
      },
    );
    if (releaseRes.status === 404) {
      releaseRes = await fetchFn(`${apiBase}/repos/${owner}/${repo}/releases`, {
        method: "POST",
        headers: { ...authHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({
          tag_name: tag,
          name: "Audit Log Signed Checkpoints",
          body: "Automated externally anchored SecureFlow audit chain checkpoints.",
          prerelease: true,
        }),
      });
    }
    if (!releaseRes.ok) {
      throw new Error(`GitHub Release lookup/creation failed with HTTP ${releaseRes.status}`);
    }
    const releaseJson = (await releaseRes.json()) as { upload_url?: string };
    const uploadBase = (releaseJson.upload_url || "").replace(/\{.*$/, "");
    if (!uploadBase) {
      throw new Error("GitHub Release response did not include upload_url.");
    }
    const assetName = `${checkpoint.checkpointId}.json`;
    const uploadRes = await fetchFn(`${uploadBase}?name=${encodeURIComponent(assetName)}`, {
      method: "POST",
      headers: {
        ...authHeaders,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(checkpoint, null, 2),
    });
    if (!uploadRes.ok) {
      throw new Error(`GitHub Release asset upload failed with HTTP ${uploadRes.status}`);
    }
    const assetJson = (await uploadRes.json().catch(() => ({}))) as {
      browser_download_url?: string;
    };
    result.githubAssetUrl = assetJson.browser_download_url ?? `${uploadBase}?name=${assetName}`;
  }

  return result;
}

export function resolveCheckpointSinksFromEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): AuditCheckpointSinkConfig {
  return {
    ...(env.AUDIT_CHECKPOINT_STORE_DIR?.trim()
      ? { storeDir: env.AUDIT_CHECKPOINT_STORE_DIR.trim() }
      : {}),
    ...(env.AUDIT_CHECKPOINT_EXTERNAL_URL?.trim()
      ? { externalUrl: env.AUDIT_CHECKPOINT_EXTERNAL_URL.trim() }
      : {}),
    ...(env.AUDIT_CHECKPOINT_EXTERNAL_TOKEN?.trim()
      ? { externalBearerToken: env.AUDIT_CHECKPOINT_EXTERNAL_TOKEN.trim() }
      : {}),
    ...(env.AUDIT_CHECKPOINT_GITHUB_REPO?.trim()
      ? { githubRepo: env.AUDIT_CHECKPOINT_GITHUB_REPO.trim() }
      : {}),
    ...(env.AUDIT_CHECKPOINT_GITHUB_TAG?.trim()
      ? { githubTag: env.AUDIT_CHECKPOINT_GITHUB_TAG.trim() }
      : {}),
    ...(env.AUDIT_CHECKPOINT_GITHUB_TOKEN?.trim()
      ? { githubToken: env.AUDIT_CHECKPOINT_GITHUB_TOKEN.trim() }
      : {}),
  };
}

/**
 * Snapshots the AuditLog chain, signs a checkpoint with the active rotating key,
 * and publishes it to configured external destinations.
 */
export async function runAuditCheckpointSweep(
  options: {
    dbClient?: AuditChainDbClient;
    signer?: AuditCheckpointSignerConfig;
    sinks?: AuditCheckpointSinkConfig;
    now?: Date;
    fetchFn?: typeof fetch;
  } = {},
): Promise<{
  checkpoint: SignedAuditChainCheckpoint;
  published: PublishCheckpointResult;
}> {
  const signer = options.signer ?? loadAuditCheckpointSignerFromEnv();
  if (!signer) {
    throw new Error(
      "Audit checkpoint signing key is not configured (set AUDIT_CHECKPOINT_PRIVATE_KEY or AUDIT_CHECKPOINT_SIGNING_KEYS).",
    );
  }

  const sinks = options.sinks ?? resolveCheckpointSinksFromEnv();
  const dbClient = options.dbClient ?? (prisma as unknown as AuditChainDbClient);
  const snapshot = await snapshotAuditChainHead(dbClient);
  const prior = sinks.storeDir ? await readLastLocalCheckpoint(sinks.storeDir) : null;

  const checkpoint = signAuditChainCheckpoint({
    chainHead: snapshot.chainHead,
    previousChainHead: prior?.chainHead ?? null,
    entryCount: snapshot.entryCount,
    timestamp: options.now ?? new Date(),
    firstEntryTimestamp: snapshot.firstEntryTimestamp,
    lastEntryTimestamp: snapshot.lastEntryTimestamp,
    signer,
  });

  const published = await publishAuditCheckpoint(checkpoint, sinks, {
    signer,
    fetchFn: options.fetchFn,
  });

  return { checkpoint, published };
}

export function isAuditCheckpointSchedulerEnabled(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  if (env.AUDIT_CHECKPOINT_ENABLED === "false") return false;
  if (env.AUDIT_CHECKPOINT_ENABLED === "true") return true;
  return Boolean(
    env.AUDIT_CHECKPOINT_PRIVATE_KEY?.trim() || env.AUDIT_CHECKPOINT_SIGNING_KEYS?.trim(),
  );
}

/**
 * Starts the periodic audit checkpoint signing and publication job in the worker process.
 */
export function startAuditCheckpointScheduler(
  options: {
    intervalMs?: number;
    dbClient?: AuditChainDbClient;
    signer?: AuditCheckpointSignerConfig;
    sinks?: AuditCheckpointSinkConfig;
  } = {},
): () => void {
  const rawEnvInterval = Number(process.env.AUDIT_CHECKPOINT_INTERVAL_MS);
  const intervalMs =
    options.intervalMs ??
    (Number.isFinite(rawEnvInterval) && rawEnvInterval > 0
      ? rawEnvInterval
      : DEFAULT_AUDIT_CHECKPOINT_INTERVAL_MS);

  const execute = async () => {
    try {
      const { checkpoint } = await runAuditCheckpointSweep({
        dbClient: options.dbClient,
        signer: options.signer,
        sinks: options.sinks,
      });
      logger.info(
        `[AuditCheckpoint] Signed checkpoint ${checkpoint.checkpointId} (head=${checkpoint.chainHead.slice(0, 12)}…, entries=${checkpoint.entryCount}, keyId=${checkpoint.keyId})`,
      );
    } catch (err) {
      logger.error("[AuditCheckpoint] Periodic checkpoint signing failed", { error: err });
    }
  };

  void execute();
  const timer = setInterval(() => {
    void execute();
  }, intervalMs);
  timer.unref?.();

  return () => {
    clearInterval(timer);
  };
}
