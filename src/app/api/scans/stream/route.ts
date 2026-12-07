import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { checkRateLimitDetailed } from "@/lib/redis";
import { TIERS, buildRateLimitHeaders, secondsUntilReset } from "@/lib/middleware/rate-limit";
import { subscribeScanStatusEvents } from "@/lib/scan-status-events";
import { streamManager } from "@/lib/sse/streamManager";

export const dynamic = "force-dynamic";

const HEARTBEAT_INTERVAL_MS = 20_000;

export async function GET(request: Request) {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const rl = await checkRateLimitDetailed(
    `rate-limit:scans-stream:user:${userId}`,
    TIERS.AI_STREAM_USER.limit,
    TIERS.AI_STREAM_USER.windowSeconds,
  );
  if (!rl.allowed) {
    const retryAfter = secondsUntilReset(rl.resetAt);
    return NextResponse.json(
      { error: "Too Many Requests" },
      {
        status: 429,
        headers: {
          "Retry-After": String(retryAfter),
          ...buildRateLimitHeaders(rl),
        },
      },
    );
  }

  const encoder = new TextEncoder();
  const streamHandle = streamManager.register(request.signal, `scans-stream:${userId}`);
  let cleanup: (() => void) | null = null;

  const stream = new ReadableStream({
    start(controller) {
      let closed = false;
      let unsubscribe: (() => void) | null = null;
      let heartbeat: ReturnType<typeof setInterval> | null = null;

      const teardown = () => {
        if (closed) return;
        closed = true;
        if (heartbeat) {
          clearInterval(heartbeat);
          heartbeat = null;
        }
        unsubscribe?.();
        unsubscribe = null;
        streamHandle.release();
        try {
          controller.close();
        } catch {
          // Stream may already be closed by client abort
        }
      };

      cleanup = teardown;

      try {
        controller.enqueue(encoder.encode(`data: ${JSON.stringify({ type: "connected" })}\n\n`));
      } catch {
        teardown();
        return;
      }

      unsubscribe = subscribeScanStatusEvents(userId, (event) => {
        if (closed || streamHandle.signal.aborted) return;
        try {
          const payload = JSON.stringify({ type: "scan_status", event });
          controller.enqueue(encoder.encode(`data: ${payload}\n\n`));
        } catch {
          teardown();
        }
      });

      heartbeat = setInterval(() => {
        if (closed || streamHandle.signal.aborted) {
          teardown();
          return;
        }
        try {
          controller.enqueue(encoder.encode(": heartbeat\n\n"));
        } catch {
          teardown();
        }
      }, HEARTBEAT_INTERVAL_MS);

      if (streamHandle.signal.aborted) {
        teardown();
      } else {
        streamHandle.signal.addEventListener("abort", teardown, { once: true });
      }
    },
    cancel() {
      cleanup?.();
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
      ...buildRateLimitHeaders(rl),
    },
  });
}
