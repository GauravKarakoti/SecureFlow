import { describe, expect, it } from "vitest";
import { SseReplayBuffer, replaySinceWithResync } from "./replay-buffer";
import { BackpressureStreamMultiplexer, formatSseWireFrame } from "./sequence-backpressure";
import { drainMultiplexedWireFrames } from "./streamManager";

describe("sequence-backpressure", () => {
  it("resumes missed events when within buffer window and emits RESYNC_REQUIRED on eviction gap", () => {
    const buffer = new SseReplayBuffer<{ step: number }>(3);
    buffer.push("progress", { step: 1 }); // seq 1
    buffer.push("progress", { step: 2 }); // seq 2
    buffer.push("progress", { step: 3 }); // seq 3
    buffer.push("progress", { step: 4 }); // seq 4 -> evicts seq 1 (buffer holds 2,3,4)

    const okResume = replaySinceWithResync(buffer, "2");
    expect(okResume.status).toBe("ok");
    expect(okResume.events.map((e) => e.seq)).toEqual([3, 4]);

    const gapResume = replaySinceWithResync(buffer, "0");
    expect(gapResume.status).toBe("resync_required");
    expect(gapResume.resyncFrame).toContain("event: RESYNC_REQUIRED");
    expect(gapResume.resyncFrame).toContain("EVICTED_SEQUENCE_GAP");
  });

  it("sheds oldest progress frames under backpressure while preserving terminal frames", () => {
    const mux = new BackpressureStreamMultiplexer<{ msg: string }>(3);
    mux.subscribe("sub-1");

    mux.publish("progress", { msg: "p1" });
    mux.publish("progress", { msg: "p2" });
    mux.publish("progress", { msg: "p3" });
    mux.publish("completed", { msg: "done" });

    const stats = mux.getStats("sub-1");
    expect(stats.queued).toBe(3);
    expect(stats.droppedProgress).toBe(1);

    const drained = mux.drain("sub-1");
    expect(drained.map((f) => f.data.msg)).toEqual(["p2", "p3", "done"]);
    expect(drained[2].priority).toBe("terminal");
  });

  it("formats valid SSE wire frames and wires drainMultiplexedWireFrames into streamManager", () => {
    const frame = formatSseWireFrame({ id: "9", event: "progress", data: { pct: 50 } });
    expect(frame).toBe('id: 9\nevent: progress\ndata: {"pct":50}\n\n');

    const mux = new BackpressureStreamMultiplexer<{ ok: boolean }>(4);
    mux.subscribe("sub-a");
    mux.publish("completed", { ok: true });
    const frames = drainMultiplexedWireFrames(mux, "sub-a");
    expect(frames).toHaveLength(1);
    expect(frames[0]).toContain("event: completed");
  });
});
