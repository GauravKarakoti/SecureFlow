import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

/**
 * GET /api/health
 *
 * Lightweight Kubernetes/Docker liveness probe.
 * Confirms the Next.js server process is alive and able to handle HTTP requests
 * without checking external dependencies (database, Redis, or LLM providers)
 * and without requiring authentication or rate limiting.
 *
 * Returns minimal JSON and never exposes secrets, versions, or connection strings.
 */
export async function GET() {
  return NextResponse.json(
    { status: "ok" },
    {
      status: 200,
      headers: {
        "Cache-Control": "no-store, no-cache, must-revalidate",
      },
    },
  );
}
