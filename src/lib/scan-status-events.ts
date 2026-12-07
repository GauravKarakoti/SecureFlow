import crypto from "crypto";
import { redis } from "@/lib/queue/redis";

export type ScanStatusEventType = "STARTED" | "COMPLETED" | "FAILED";

export interface ScanStatusEvent {
  eventId: string;
  type: ScanStatusEventType;
  repositoryId: string;
  repositoryFullName: string;
  prNumber: number;
  pullRequestId?: string | null;
  prTitle?: string | null;
  status: string;
  findingsCount?: number;
  timestamp: string;
}

export type PublishScanStatusInput = Omit<ScanStatusEvent, "eventId" | "timestamp"> & {
  eventId?: string;
  timestamp?: string;
};

export const SCAN_STATUS_CHANNEL_PREFIX = "scan-status:";

export function scanStatusChannelForUser(userId: string): string {
  return `${SCAN_STATUS_CHANNEL_PREFIX}${userId}`;
}

export async function publishScanStatusEvent(
  userId: string,
  event: PublishScanStatusInput,
): Promise<void> {
  if (!userId || typeof redis?.publish !== "function") {
    return;
  }

  const payload: ScanStatusEvent = {
    ...event,
    eventId: event.eventId || crypto.randomUUID(),
    timestamp: event.timestamp || new Date().toISOString(),
  };

  await redis.publish(scanStatusChannelForUser(userId), JSON.stringify(payload));
}

export function subscribeScanStatusEvents(
  userId: string,
  onEvent: (event: ScanStatusEvent) => void,
): () => void {
  if (!userId) {
    return () => {};
  }

  const channel = scanStatusChannelForUser(userId);
  const subscriber = redis.duplicate();
  let closed = false;

  subscriber.on("error", () => {
    // Non-fatal: SSE connection continues serving heartbeats until client disconnects
  });

  subscriber
    .subscribe(channel)
    .then(() => {
      if (closed) {
        subscriber.unsubscribe(channel).catch(() => {});
        subscriber.disconnect();
      }
    })
    .catch(() => {});

  subscriber.on("message", (ch: string, message: string) => {
    if (closed || ch !== channel) return;
    try {
      const parsed = JSON.parse(message) as ScanStatusEvent;
      if (
        parsed &&
        typeof parsed.type === "string" &&
        typeof parsed.repositoryFullName === "string"
      ) {
        onEvent(parsed);
      }
    } catch {
      // Ignore malformed Pub/Sub message
    }
  });

  return () => {
    if (closed) return;
    closed = true;
    subscriber.unsubscribe(channel).catch(() => {});
    subscriber.disconnect();
  };
}
