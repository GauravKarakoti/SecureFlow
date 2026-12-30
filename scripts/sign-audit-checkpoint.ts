/**
 * Sign & Publish Audit Chain Checkpoint CLI (#3260)
 *
 * Snapshots the latest AuditLog chain head, signs it with the configured rotating
 * private key, and publishes it to external sinks (`--store-dir`, GitHub Release,
 * or external webhook URL). Also supports `--generate-key` to bootstrap or rotate
 * an Ed25519 signing keypair cleanly.
 */

import fs from "node:fs/promises";
import prisma from "../src/lib/prisma";
import { generateAuditCheckpointKeyPair } from "../src/lib/audit/signed-checkpoints";
import {
  resolveCheckpointSinksFromEnv,
  runAuditCheckpointSweep,
  type AuditCheckpointSinkConfig,
} from "../src/lib/audit/checkpoint-job";

async function main() {
  const argv = process.argv.slice(2);
  if (argv.includes("--generate-key")) {
    const keyIdArg = argv.find((a) => a.startsWith("--key-id="))?.slice("--key-id=".length);
    const keyOutFile = argv
      .find((a) => a.startsWith("--out-private-key="))
      ?.slice("--out-private-key=".length);
    const pubOutFile = argv
      .find((a) => a.startsWith("--out-public-key="))
      ?.slice("--out-public-key=".length);
    const pair = generateAuditCheckpointKeyPair(keyIdArg || undefined);

    if (keyOutFile) {
      await fs.writeFile(keyOutFile, pair.privateKeyPem, { mode: 0o600 });
    }
    if (pubOutFile) {
      await fs.writeFile(pubOutFile, pair.publicKeyPem, { mode: 0o644 });
    }

    process.stdout.write(
      `${JSON.stringify(
        {
          keyId: pair.keyId,
          algorithm: pair.algorithm,
          publicKeyPem: pair.publicKeyPem,
          wroteKeyFile: Boolean(keyOutFile),
          wrotePublicFile: Boolean(pubOutFile),
        },
        null,
        2,
      )}\n`,
    );
    if (!keyOutFile) {
      console.error(
        "Tip: pass --out-private-key=./audit-key.pem (0600) to write the signing key safely to disk.",
      );
    }
    return;
  }

  const storeDirArg = argv.find((a) => a.startsWith("--store-dir="))?.slice("--store-dir=".length);
  const envSinks = resolveCheckpointSinksFromEnv();
  const sinks: AuditCheckpointSinkConfig = {
    ...envSinks,
    ...(storeDirArg ? { storeDir: storeDirArg } : {}),
  };

  try {
    const { checkpoint, published } = await runAuditCheckpointSweep({
      dbClient: prisma,
      sinks,
    });
    console.log(
      JSON.stringify(
        {
          checkpointId: checkpoint.checkpointId,
          chainHead: checkpoint.chainHead,
          entryCount: checkpoint.entryCount,
          timestamp: checkpoint.timestamp,
          keyId: checkpoint.keyId,
          algorithm: checkpoint.algorithm,
          published,
        },
        null,
        2,
      ),
    );
  } finally {
    await prisma.$disconnect().catch(() => {});
  }
}

const isTestEnv = process.env.NODE_ENV === "test" || process.env.VITEST === "true";
const isMain = process.argv[1] && /sign-audit-checkpoint(\.ts|\.js)?$/.test(process.argv[1]);
if (!isTestEnv && isMain) {
  void main();
}
