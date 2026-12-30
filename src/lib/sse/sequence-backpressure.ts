import type { BufferedSseEvent } from "./replay-buffer";

export interface SequenceResumeResult<T = unknown> {
  status: "ok" | "resync_required";
  events: BufferedSseEvent<T>[];
  oldestAvailableSeq: number | null;
  latestSeq: number;
  resyncFrame?: string;
}

export interface QueuedSseFrame<T = unknown> {
  id: string;
  seq: number;
  event: string;
  data: T;
  priority: "terminal" | "progress";
}

export interface SubscriberQueueStats {
  queued: number;
  droppedProgress: number;
}

const TERMINAL_EVENTS = new Set(["completed", "failed", "done", "error", "resync_required"]);

export function isTerminalSseEvent(eventName: string, data?: unknown): boolean {
  const lower = eventName.trim().toLowerCase();
  if (TERMINAL_EVENTS.has(lower)) return true;
  if (data && typeof data === "object" && "type" in data) {
    const typeVal = String((data as { type?: unknown }).type ?? "").toLowerCase();
    if (TERMINAL_EVENTS.has(typeVal)) return true;
  }
  return false;
}

export function formatSseWireFrame(input: {
  id?: string | number;
  event?: string;
  data: unknown;
}): string {
  const lines: string[] = [];
  if (input.id !== undefined) lines.push(`id: ${String(input.id)}`);
  if (input.event) lines.push(`event: ${input.event}`);
  const serialized = typeof input.data === "string" ? input.data : JSON.stringify(input.data);
  lines.push(`data: ${serialized}`);
  return `${lines.join("\n")}\n\n`;
}

export function resolveSequenceResume<T>(
  bufferedEvents: readonly BufferedSseEvent<T>[],
  latestSeq: number,
  evictedCount: number,
  lastEventId: string | null | undefined,
): SequenceResumeResult<T> {
  const oldestAvailableSeq = bufferedEvents.length > 0 ? bufferedEvents[0].seq : null;

  if (!lastEventId) {
    return {
      status: "ok",
      events: [],
      oldestAvailableSeq,
      latestSeq,
    };
  }

  const parsedSeq = Number(lastEventId.trim());
  if (!Number.isFinite(parsedSeq) || parsedSeq < 0) {
    return {
      status: "resync_required",
      events: [],
      oldestAvailableSeq,
      latestSeq,
      resyncFrame: formatSseWireFrame({
        event: "RESYNC_REQUIRED",
        data: { reason: "INVALID_LAST_EVENT_ID", oldestAvailableSeq, latestSeq },
      }),
    };
  }

  if (evictedCount > 0 && oldestAvailableSeq !== null && parsedSeq < oldestAvailableSeq - 1) {
    return {
      status: "resync_required",
      events: [],
      oldestAvailableSeq,
      latestSeq,
      resyncFrame: formatSseWireFrame({
        event: "RESYNC_REQUIRED",
        data: {
          reason: "EVICTED_SEQUENCE_GAP",
          requestedSinceSeq: parsedSeq,
          oldestAvailableSeq,
          latestSeq,
        },
      }),
    };
  }

  if (evictedCount > 0 && bufferedEvents.length === 0 && parsedSeq < latestSeq) {
    return {
      status: "resync_required",
      events: [],
      oldestAvailableSeq: null,
      latestSeq,
      resyncFrame: formatSseWireFrame({
        event: "RESYNC_REQUIRED",
        data: {
          reason: "BUFFER_EMPTY_AFTER_EVICTION",
          requestedSinceSeq: parsedSeq,
          oldestAvailableSeq: null,
          latestSeq,
        },
      }),
    };
  }

  return {
    status: "ok",
    events: bufferedEvents.filter((e) => e.seq > parsedSeq),
    oldestAvailableSeq,
    latestSeq,
  };
}

export class BackpressureStreamMultiplexer<T = unknown> {
  private readonly maxQueueSize: number;
  private readonly subscribers = new Map<string, QueuedSseFrame<T>[]>();
  private readonly droppedCounts = new Map<string, number>();
  private seqCounter = 0;

  constructor(maxQueueSize = 32) {
    this.maxQueueSize = Math.max(2, Math.floor(maxQueueSize));
  }

  subscribe(subscriberId: string): void {
    if (!this.subscribers.has(subscriberId)) {
      this.subscribers.set(subscriberId, []);
      this.droppedCounts.set(subscriberId, 0);
    }
  }

  unsubscribe(subscriberId: string): void {
    this.subscribers.delete(subscriberId);
    this.droppedCounts.delete(subscriberId);
  }

  publish(event: string, data: T): QueuedSseFrame<T> {
    this.seqCounter += 1;
    const priority = isTerminalSseEvent(event, data) ? "terminal" : "progress";
    const frame: QueuedSseFrame<T> = {
      id: String(this.seqCounter),
      seq: this.seqCounter,
      event,
      data,
      priority,
    };

    for (const [id, queue] of this.subscribers) {
      if (queue.length >= this.maxQueueSize) {
        // Shed oldest non-terminal progress frame so terminal events are preserved
        const dropIndex = queue.findIndex((item) => item.priority === "progress");
        if (dropIndex >= 0) {
          queue.splice(dropIndex, 1);
          this.droppedCounts.set(id, (this.droppedCounts.get(id) ?? 0) + 1);
        } else if (priority === "progress") {
          this.droppedCounts.set(id, (this.droppedCounts.get(id) ?? 0) + 1);
          continue;
        } else {
          queue.shift();
        }
      }
      queue.push(frame);
    }

    return frame;
  }

  drain(subscriberId: string): QueuedSseFrame<T>[] {
    const queue = this.subscribers.get(subscriberId);
    if (!queue || queue.length === 0) return [];
    const drained = [...queue];
    queue.length = 0;
    return drained;
  }

  drainWireFrames(subscriberId: string): string[] {
    return this.drain(subscriberId).map((f) =>
      formatSseWireFrame({ id: f.id, event: f.event, data: f.data }),
    );
  }

  getStats(subscriberId: string): SubscriberQueueStats {
    return {
      queued: this.subscribers.get(subscriberId)?.length ?? 0,
      droppedProgress: this.droppedCounts.get(subscriberId) ?? 0,
    };
  }
}
