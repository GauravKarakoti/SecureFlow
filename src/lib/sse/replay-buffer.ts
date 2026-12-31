/**
 * Real-time SSE scan progress multiplexer with bounded Last-Event-ID
 * replay buffer and phase progress computation (#2784).
 */

import {
  resolveSequenceResume,
  type SequenceResumeResult,
} from "./sequence-backpressure";
import {
  evaluateSseReconnectSequence,
  formatSseResyncControlFrame,
  type SseReconnectDecision,
} from "./tenant-resync-multiplexer";

export type ScanProgressPhase =
  | "QUEUED"
  | "PRECHECK"
  | "DETERMINISTIC"
  | "LLM_ANALYSIS"
  | "PERSISTING"
  | "COMPLETED"
  | "FAILED";

export interface BufferedSseEvent<T = unknown> {
  id: string;
  seq: number;
  event: string;
  data: T;
  timestampMs: number;
}

const PHASE_PROGRESS: Record<ScanProgressPhase, number> = {
  QUEUED: 5,
  PRECHECK: 20,
  DETERMINISTIC: 45,
  LLM_ANALYSIS: 75,
  PERSISTING: 92,
  COMPLETED: 100,
  FAILED: 100,
};

export function computeScanPhaseProgress(phase: ScanProgressPhase | string): number {
  const key = String(phase).trim().toUpperCase() as ScanProgressPhase;
  return PHASE_PROGRESS[key] ?? 0;
}

export function formatSseFrame(input: {
  id?: string;
  event?: string;
  data: unknown;
}): string {
  const lines: string[] = [];
  if (input.id) lines.push(`id: ${input.id}`);
  if (input.event) lines.push(`event: ${input.event}`);
  const serialized = typeof input.data === "string" ? input.data : JSON.stringify(input.data);
  lines.push(`data: ${serialized}`);
  return `${lines.join("\n")}\n\n`;
}

export function formatSseHeartbeat(): string {
  return ": keepalive\n\n";
}

export class SseReplayBuffer<T = unknown> {
  private readonly maxCapacity: number;
  private readonly buffer: BufferedSseEvent<T>[] = [];
  private seqCounter = 0;
  private evictedTotal = 0;

  constructor(maxCapacity = 200) {
    this.maxCapacity = Math.max(1, Math.floor(maxCapacity));
  }

  push(event: string, data: T, timestampMs = Date.now()): BufferedSseEvent<T> {
    this.seqCounter += 1;
    const entry: BufferedSseEvent<T> = {
      id: String(this.seqCounter),
      seq: this.seqCounter,
      event,
      data,
      timestampMs,
    };

    if (this.buffer.length >= this.maxCapacity) {
      this.buffer.shift();
      this.evictedTotal += 1;
    }
    this.buffer.push(entry);
    return entry;
  }

  replaySince(lastEventId: string | null | undefined): BufferedSseEvent<T>[] {
    if (!lastEventId) return [];
    const parsedSeq = Number(lastEventId.trim());
    if (!Number.isFinite(parsedSeq) || parsedSeq < 0) {
      return [];
    }
    return this.buffer.filter((e) => e.seq > parsedSeq);
  }

  size(): number {
    return this.buffer.length;
  }

  get evictedCount(): number {
    return this.evictedTotal;
  }

  snapshot(): { events: BufferedSseEvent<T>[]; latestSeq: number; evictedCount: number } {
    return {
      events: [...this.buffer],
      latestSeq: this.seqCounter,
      evictedCount: this.evictedTotal,
    };
  }
}

export function replaySinceWithResync<T>(
  buffer: SseReplayBuffer<T>,
  lastEventId: string | null | undefined,
): SequenceResumeResult<T> {
  const snap = buffer.snapshot();
  return resolveSequenceResume(snap.events, snap.latestSeq, snap.evictedCount, lastEventId);
}

/**
 * Verifies a tenant-scoped `Last-Event-ID` token against the active stream
 * buffer, returning replay frames or emitting a `resync` control frame on gaps (#3387).
 */
export function replaySinceEventIdVerified<T>(
  buffer: SseReplayBuffer<T>,
  options: {
    lastEventId: string | null | undefined;
    expectedTenantId: string;
    streamKey: string;
    allowBareNumericSeq?: boolean;
  },
): {
  decision: SseReconnectDecision;
  events: BufferedSseEvent<T>[];
  resyncFrame?: string;
} {
  const snap = buffer.snapshot();
  const oldestSeq = snap.events.length > 0 ? snap.events[0]!.seq : 0;
  const decision = evaluateSseReconnectSequence({
    lastEventId: options.lastEventId,
    oldestSeq,
    newestSeq: snap.latestSeq,
    expectedTenantId: options.expectedTenantId,
    streamKey: options.streamKey,
    allowBareNumericSeq: options.allowBareNumericSeq,
  });

  if (decision.requiresResync) {
    return {
      decision,
      events: [],
      resyncFrame: formatSseResyncControlFrame({
        reason: decision.reason,
        resumeFromSeq: decision.resumeFromSeq,
        newestSeq: snap.latestSeq,
      }),
    };
  }

  if (!decision.allowed) {
    return {
      decision,
      events: [],
    };
  }

  return {
    decision,
    events: snap.events.filter((e) => e.seq >= decision.resumeFromSeq),
  };
}

const userReplayBuffers = new Map<string, SseReplayBuffer<unknown>>();

export function getUserScanReplayBuffer(userId: string): SseReplayBuffer<unknown> {
  let buf = userReplayBuffers.get(userId);
  if (!buf) {
    buf = new SseReplayBuffer(100);
    userReplayBuffers.set(userId, buf);
  }
  return buf;
}
