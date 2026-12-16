import { describe, expect, it } from "vitest";
import {
  SseReplayBuffer,
  computeScanPhaseProgress,
  formatSseFrame,
  formatSseHeartbeat,
} from "./replay-buffer";

describe("sse replay-buffer (#2784)", () => {
  it("replays only events newer than Last-Event-ID without duplicates", () => {
    const buf = new SseReplayBuffer<{ phase: string }>(10);
    const e1 = buf.push("scan_status", { phase: "QUEUED" });
    buf.push("scan_status", { phase: "PRECHECK" });
    buf.push("scan_status", { phase: "DETERMINISTIC" });

    const missed = buf.replaySince(e1.id);
    expect(missed).toHaveLength(2);
    expect(missed.map((e) => e.data.phase)).toEqual(["PRECHECK", "DETERMINISTIC"]);
    expect(buf.replaySince(null)).toEqual([]);
    expect(buf.replaySince("invalid")).toEqual([]);
  });

  it("evicts oldest events deterministically at maxCapacity", () => {
    const buf = new SseReplayBuffer<number>(3);
    buf.push("tick", 1);
    buf.push("tick", 2);
    buf.push("tick", 3);
    buf.push("tick", 4);

    expect(buf.size()).toBe(3);
    expect(buf.evictedCount).toBe(1);
    expect(buf.replaySince("0").map((e) => e.data)).toEqual([2, 3, 4]);
  });

  it("formats SSE frames, heartbeats, and phase progress percentages", () => {
    expect(computeScanPhaseProgress("QUEUED")).toBe(5);
    expect(computeScanPhaseProgress("LLM_ANALYSIS")).toBe(75);
    expect(computeScanPhaseProgress("COMPLETED")).toBe(100);

    const frame = formatSseFrame({
      id: "42",
      event: "scan_status",
      data: { ok: true },
    });
    expect(frame).toBe('id: 42\nevent: scan_status\ndata: {"ok":true}\n\n');
    expect(formatSseHeartbeat()).toBe(": keepalive\n\n");
  });
});
