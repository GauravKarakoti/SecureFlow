/**
 * Offline Audit Log & Signed Checkpoint Verifier CLI (#3260)
 *
 * Verifies an exported audit log file against externally signed checkpoints
 * and distributed public keys WITHOUT any database connection or private key.
 *
 * Usage:
 *   npm run audit:verify-export -- --export=audit-export.json --checkpoints=checkpoints.jsonl --public-keys=public-keys.json
 */

import fs from "node:fs/promises";
import { parseAuditPublicKeySet } from "../src/lib/audit/signed-checkpoints";
import {
  verifyOfflineAuditExport,
  type OfflineAuditVerificationResult,
} from "../src/lib/audit/offline-verifier";

export interface VerifyExportCliArgs {
  exportPath?: string;
  checkpointsPath?: string;
  publicKeysPath?: string;
  publicKeyPemPath?: string;
  keyId?: string;
  json?: boolean;
  allowEmptyCheckpoints?: boolean;
}

export function parseVerifyExportCliArgs(argv: readonly string[]): VerifyExportCliArgs {
  const args: VerifyExportCliArgs = {};
  for (const arg of argv) {
    if (arg.startsWith("--export=")) {
      args.exportPath = arg.slice("--export=".length);
    } else if (arg.startsWith("--checkpoints=")) {
      args.checkpointsPath = arg.slice("--checkpoints=".length);
    } else if (arg.startsWith("--public-keys=")) {
      args.publicKeysPath = arg.slice("--public-keys=".length);
    } else if (arg.startsWith("--public-key=")) {
      args.publicKeyPemPath = arg.slice("--public-key=".length);
    } else if (arg.startsWith("--key-id=")) {
      args.keyId = arg.slice("--key-id=".length);
    } else if (arg === "--json") {
      args.json = true;
    } else if (arg === "--allow-empty-checkpoints") {
      args.allowEmptyCheckpoints = true;
    }
  }
  return args;
}

export async function runOfflineVerifyCliFromFiles(
  args: VerifyExportCliArgs,
): Promise<OfflineAuditVerificationResult> {
  if (!args.exportPath) {
    throw new Error("Missing required flag: --export=<path-to-audit-export.json>");
  }
  if (!args.checkpointsPath && !args.allowEmptyCheckpoints) {
    throw new Error("Missing required flag: --checkpoints=<path-to-checkpoints.json|jsonl>");
  }

  const exportContent = await fs.readFile(args.exportPath, "utf8");
  const checkpointsContent = args.checkpointsPath
    ? await fs.readFile(args.checkpointsPath, "utf8")
    : "[]";

  let publicKeys: ReturnType<typeof parseAuditPublicKeySet> = [];
  if (args.publicKeysPath) {
    const rawKeys = await fs.readFile(args.publicKeysPath, "utf8");
    publicKeys = parseAuditPublicKeySet(rawKeys);
  } else if (args.publicKeyPemPath) {
    const rawPem = await fs.readFile(args.publicKeyPemPath, "utf8");
    publicKeys = [
      {
        keyId: args.keyId?.trim() || "audit-v1",
        publicKeyPem: rawPem,
        status: "active",
      },
    ];
  } else if (process.env.AUDIT_CHECKPOINT_PUBLIC_KEYS) {
    publicKeys = parseAuditPublicKeySet(process.env.AUDIT_CHECKPOINT_PUBLIC_KEYS);
  }

  return verifyOfflineAuditExport({
    entries: exportContent,
    checkpoints: checkpointsContent,
    publicKeys,
    requireCheckpoints: !args.allowEmptyCheckpoints,
  });
}

async function main() {
  const args = parseVerifyExportCliArgs(process.argv.slice(2));
  try {
    const result = await runOfflineVerifyCliFromFiles(args);

    if (args.json) {
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.valid ? 0 : 1);
    }

    if (result.valid) {
      console.log(
        `✅ Offline audit verification passed: ${result.verifiedEntries} entries and ${result.verifiedCheckpoints} signed checkpoint(s) verified.`,
      );
      console.log(`   Chain head: ${result.latestChainHead}`);
      console.log(`   Key IDs used: ${result.keyIdsUsed.join(", ") || "none"}`);
      process.exit(0);
    }

    console.error("❌ OFFLINE AUDIT VERIFICATION FAILED!");
    console.error(`   Code: ${result.failureCode}`);
    console.error(`   Reason: ${result.reason}`);
    if (result.failedEntryId !== undefined) {
      console.error(`   Failed Entry: ${result.failedEntryId} (index ${result.failedEntryIndex})`);
    }
    if (result.failedCheckpointId !== undefined) {
      console.error(`   Failed Checkpoint: ${result.failedCheckpointId}`);
    }
    process.exit(1);
  } catch (err) {
    console.error(`💥 Verification error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

const isTestEnv = process.env.NODE_ENV === "test" || process.env.VITEST === "true";
const isMain = process.argv[1] && /verify-audit-export(\.ts|\.js)?$/.test(process.argv[1]);
if (!isTestEnv && isMain) {
  void main();
}
