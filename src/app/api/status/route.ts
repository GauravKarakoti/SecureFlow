import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { runHealthCheck } from "@/lib/health-check";

export const dynamic = "force-dynamic";

/**
 * GET /api/status
 *
 * Authenticated system status endpoint for the `/dashboard/status` view.
 * Returns detailed per-component health checks (PostgreSQL, Redis, Groq LLM)
 * and supports Server-Sent Events (`?stream=true` or `Accept: text/event-stream`).
 */
export async function GET(req?: NextRequest) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const wantsStream =
    req?.nextUrl?.searchParams?.get("stream") === "true" ||
    req?.headers?.get("accept")?.includes("text/event-stream");

  if (wantsStream) {
    const encoder = new TextEncoder();
    let intervalId: ReturnType<typeof setInterval> | null = null;
    let closed = false;

    const stream = new ReadableStream({
      async start(controller) {
        const sendReport = async () => {
          if (closed) return;
          try {
            const report = await runHealthCheck();
            controller.enqueue(encoder.encode(`data: ${JSON.stringify(report)}\n\n`));
          } catch {
            // Ignore temporary probe failures during streaming
          }
        };

        const teardown = () => {
          if (closed) return;
          closed = true;
          if (intervalId) {
            clearInterval(intervalId);
            intervalId = null;
          }
          try {
            controller.close();
          } catch {
            // Controller already closed
          }
        };

        req?.signal?.addEventListener("abort", teardown, { once: true });

        await sendReport();
        if (closed || req?.signal?.aborted) {
          teardown();
          return;
        }
        intervalId = setInterval(sendReport, 30_000);
      },
      cancel() {
        closed = true;
        if (intervalId) clearInterval(intervalId);
      },
    });

    return new Response(stream, {
      headers: {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
        "X-Accel-Buffering": "no",
      },
    });
  }

  const report = await runHealthCheck();
  const status = report.status === "down" ? 503 : 200;

  return NextResponse.json(report, {
    status,
    headers: {
      "Cache-Control": "no-store, no-cache, must-revalidate",
    },
  });
}
