#!/usr/bin/env tsx
/**
 * Zero-Downtime Batched Key Rotation CLI for Sensitive Columns (#3259)
 *
 * Re-wraps per-record DEKs across installation/OAuth tokens, notification webhooks,
 * SSO client secrets, and stored finding snippets in resumable batches.
 *
 * Usage:
 *   npm run encryption:rotate -- --target-key-version=v2 --batch-size=100 --state-file=./rotation.state.json
 */

import prisma from "../src/lib/prisma";
import {
  generateMasterKeyHex,
  loadKeyWrappingProviderFromEnv,
} from "../src/lib/security/envelope-encryption";
import { decryptText as decryptFindingLegacyText } from "../src/lib/security/finding-encryption";
import { decryptWebhookUrl } from "../src/lib/integrations/chat-webhook";
import {
  rotateSensitiveDataBatch,
  SENSITIVE_ROTATION_MODELS,
  type SensitiveRotationModel,
} from "../src/lib/security/sensitive-columns";

export interface RotateKeysCliArgs {
  targetKeyVersion?: string;
  batchSize: number;
  stateFilePath?: string;
  models?: SensitiveRotationModel[];
  dryRun: boolean;
  generateMasterKey: boolean;
  help: boolean;
}

export function parseRotateKeysArgs(argv: readonly string[]): RotateKeysCliArgs {
  let targetKeyVersion: string | undefined;
  let batchSize = 100;
  let stateFilePath: string | undefined;
  let models: SensitiveRotationModel[] | undefined;
  let dryRun = false;
  let generateMasterKey = false;
  let help = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith("--target-key-version=")) {
      targetKeyVersion = arg.slice("--target-key-version=".length).trim();
    } else if (arg === "--target-key-version" && argv[i + 1]) {
      targetKeyVersion = argv[++i]!.trim();
    } else if (arg.startsWith("--batch-size=")) {
      const parsed = Number.parseInt(arg.slice("--batch-size=".length), 10);
      if (Number.isFinite(parsed) && parsed > 0) batchSize = parsed;
    } else if (arg === "--batch-size" && argv[i + 1]) {
      const parsed = Number.parseInt(argv[++i]!, 10);
      if (Number.isFinite(parsed) && parsed > 0) batchSize = parsed;
    } else if (arg.startsWith("--state-file=")) {
      stateFilePath = arg.slice("--state-file=".length).trim();
    } else if (arg === "--state-file" && argv[i + 1]) {
      stateFilePath = argv[++i]!.trim();
    } else if (arg.startsWith("--models=")) {
      const list = arg
        .slice("--models=".length)
        .split(",")
        .map((m) => m.trim())
        .filter((m): m is SensitiveRotationModel =>
          (SENSITIVE_ROTATION_MODELS as readonly string[]).includes(m),
        );
      if (list.length > 0) models = list;
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--generate-master-key") {
      generateMasterKey = true;
    } else if (arg === "--help" || arg === "-h") {
      help = true;
    }
  }

  return {
    targetKeyVersion,
    batchSize,
    stateFilePath,
    models,
    dryRun,
    generateMasterKey,
    help,
  };
}

export async function runKeyRotationCli(args: RotateKeysCliArgs, dbClient = prisma) {
  const provider = loadKeyWrappingProviderFromEnv();
  if (!provider) {
    throw new Error(
      "Master key or KMS provider not configured (set ENCRYPTION_MASTER_KEY / ENCRYPTION_MASTER_KEYS or ENCRYPTION_KMS_ENDPOINT).",
    );
  }

  return rotateSensitiveDataBatch(dbClient, {
    batchSize: args.batchSize,
    targetKeyVersion: args.targetKeyVersion,
    stateFilePath: args.stateFilePath,
    models: args.models,
    dryRun: args.dryRun,
    provider,
    legacyDecryptFn: (val, model) => {
      if (model === "finding") {
        return decryptFindingLegacyText(val) ?? val;
      }
      if (model === "user" || model === "chatAlertChannel") {
        return decryptWebhookUrl(val);
      }
      return val;
    },
  });
}

async function main() {
  const args = parseRotateKeysArgs(process.argv.slice(2));
  if (args.help) {
    console.log(
      "Usage: npm run encryption:rotate -- [--target-key-version=v2] [--batch-size=100] [--state-file=./rotation.state.json] [--models=account,user,chatAlertChannel,outboundWebhook,organizationSsoConfig,finding] [--dry-run]",
    );
    return;
  }

  if (args.generateMasterKey) {
    const keyHex = generateMasterKeyHex();
    console.log(
      `Generated 256-bit master key (${keyHex.length} hex chars). Save directly into ENCRYPTION_MASTER_KEYS without committing.`,
    );
    console.log(keyHex);
    return;
  }

  try {
    const result = await runKeyRotationCli(args, prisma);
    console.log(
      JSON.stringify(
        {
          targetKeyVersion: result.targetKeyVersion,
          completedModels: result.completedModels,
          totalScanned: result.totalScanned,
          totalRotated: result.totalRotated,
          totalSkipped: result.totalSkipped,
          totalFailed: result.totalFailed,
          resumeStateFile: args.stateFilePath ?? null,
        },
        null,
        2,
      ),
    );
    const exitCode = result.totalFailed > 0 ? 1 : 0;
    process.exitCode = exitCode;
  } finally {
    await Promise.race([
      prisma.$disconnect().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 2000)),
    ]);
  }
}

const isTestEnv = process.env.NODE_ENV === "test" || process.env.VITEST === "true";
const isMain = process.argv[1] && /rotate-encryption-keys(\.ts|\.js)?$/.test(process.argv[1]);
if (!isTestEnv && isMain) {
  main()
    .catch((error) => {
      console.error(error);
      process.exitCode = 1;
    })
    .finally(() => {
      process.exit(process.exitCode ?? 0);
    });
}
