import prisma from "../src/lib/prisma";
import { verifyFullAuditChain, type VerificationResult } from "../src/lib/audit/verify-chain";

export interface VerifyAuditCliArgs {
  cursor?: string;
  limit?: number;
  singleBatch?: boolean;
}

export function parseVerifyAuditArgs(argv: readonly string[]): VerifyAuditCliArgs {
  let cursor: string | undefined;
  let limit: number | undefined;
  let singleBatch = false;

  for (const arg of argv) {
    if (arg.startsWith("--cursor=")) {
      cursor = arg.slice("--cursor=".length);
    } else if (arg.startsWith("--limit=")) {
      const parsed = parseInt(arg.slice("--limit=".length), 10);
      if (Number.isFinite(parsed) && parsed > 0) {
        limit = parsed;
      }
    } else if (arg === "--single-batch") {
      singleBatch = true;
    }
  }

  return { cursor, limit, singleBatch };
}

export async function runAuditChainVerification(
  dbClient: any,
  args: VerifyAuditCliArgs = {},
): Promise<VerificationResult> {
  return verifyFullAuditChain(dbClient, {
    cursor: args.cursor,
    limit: args.limit,
    singleBatch: args.singleBatch,
  });
}

async function main() {
  console.log("🔒 Verifying SecureFlow Audit Log cryptographic hash chain...");

  try {
    const cliArgs = parseVerifyAuditArgs(process.argv.slice(2));
    const result = await runAuditChainVerification(prisma, cliArgs);

    if (result.valid) {
      console.log(`✅ Audit log chain is valid! Verified ${result.totalVerified} entries.`);
      if (result.hasMore && result.nextCursor) {
        console.log(`ℹ️  Next batch cursor: ${result.nextCursor}`);
      }
      process.exit(0);
    } else {
      console.error("❌ AUDIT LOG CHAIN INTEGRITY VIOLATION DETECTED!");
      console.error(`- Broken Entry ID: ${result.brokenEntryId || result.firstInvalidEntryId}`);
      console.error(`- Expected Hash: ${result.expectedHash}`);
      console.error(`- Actual Hash: ${result.actualHash}`);
      console.error(`- Verified entries before break: ${result.totalVerified}`);
      console.error(`- Reason: ${result.reason}`);
      process.exit(1);
    }
  } catch (error: any) {
    console.error("💥 Error executing audit log verification:", error?.message || error);
    process.exit(1);
  } finally {
    await prisma.$disconnect().catch(() => {});
  }
}

const isTestEnv = process.env.NODE_ENV === "test" || process.env.VITEST === "true";
if (!isTestEnv) {
  void main();
}
