import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { resolveSecretValue } from "@/lib/secret-config";
import { isServerShuttingDown } from "@/lib/server/shutdown";

export const dynamic = "force-dynamic";

const REQUIRED_READY_ENV_VARS = ["DATABASE_URL", "AUTH_SECRET"] as const;
const READY_DB_TIMEOUT_MS = 5000;

interface EnvCheckResult {
  envOk: boolean;
  hasDatabaseUrl: boolean;
}

function checkRequiredEnv(): EnvCheckResult {
  let hasDatabaseUrl = false;
  let allPresent = true;

  for (const key of REQUIRED_READY_ENV_VARS) {
    try {
      const value = resolveSecretValue(key);
      const present = typeof value === "string" && value.trim().length > 0;
      if (key === "DATABASE_URL") {
        hasDatabaseUrl = present;
      }
      if (!present) {
        allPresent = false;
      }
    } catch {
      allPresent = false;
    }
  }

  return { envOk: allPresent, hasDatabaseUrl };
}

async function checkDatabase(): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    const queryPromise = prisma.$queryRaw`SELECT 1`;
    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error("Readiness database probe timed out"));
      }, READY_DB_TIMEOUT_MS);
    });
    await Promise.race([queryPromise, timeoutPromise]);
    return true;
  } catch {
    return false;
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}

/**
 * GET /api/ready
 *
 * Lightweight Kubernetes/Docker readiness probe.
 * Verifies required environment variables are configured and PostgreSQL
 * answers a minimal `SELECT 1` query. Excluded from auth and rate limiting.
 * Never exposes secrets, versions, hostnames, or connection strings.
 */
export async function GET() {
  if (isServerShuttingDown()) {
    return NextResponse.json(
      {
        status: "shutting_down",
        checks: {
          server: "draining",
        },
      },
      {
        status: 503,
        headers: {
          "Cache-Control": "no-store, no-cache, must-revalidate",
        },
      },
    );
  }

  const { envOk, hasDatabaseUrl } = checkRequiredEnv();
  const dbOk = hasDatabaseUrl ? await checkDatabase() : false;
  const ready = envOk && dbOk;

  return NextResponse.json(
    {
      status: ready ? "ready" : "not_ready",
      checks: {
        env: envOk ? "ok" : "error",
        database: dbOk ? "ok" : "error",
      },
    },
    {
      status: ready ? 200 : 503,
      headers: {
        "Cache-Control": "no-store, no-cache, must-revalidate",
      },
    },
  );
}
