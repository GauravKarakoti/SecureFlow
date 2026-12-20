import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";

export const dynamic = "force-dynamic";

const HEALTH_DB_TIMEOUT_MS = 5000;

async function checkDatabase(): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    const queryPromise = prisma.$queryRaw`SELECT 1`;
    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error("Health database probe timed out"));
      }, HEALTH_DB_TIMEOUT_MS);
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
 * GET /api/health
 *
 * Orchestrator liveness/readiness probe (#2496).
 * Confirms the server process and PostgreSQL database respond (`SELECT 1`)
 * without calling external APIs (Groq, GitHub, Redis) and without requiring
 * authentication or rate limiting.
 *
 * Returns 200 `{ status: "ok" }` when the database responds, or 503
 * `{ status: "error" }` otherwise. Never exposes secrets, error details,
 * versions, hostnames, or connection strings.
 */
export async function GET() {
  const dbOk = await checkDatabase();

  return NextResponse.json(
    { status: dbOk ? "ok" : "error" },
    {
      status: dbOk ? 200 : 503,
      headers: {
        "Cache-Control": "no-store, no-cache, must-revalidate",
      },
    },
  );
}
