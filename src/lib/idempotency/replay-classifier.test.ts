import { describe, expect, it } from "vitest";
import { computeRequestFingerprint, IdempotencyRequestGuard } from "./request-guard";
import { classifyIdempotencyOutcome } from "./replay-classifier";

describe("replay-classifier", () => {
  it("produces identical payload hashes regardless of JSON key order", () => {
    const f1 = computeRequestFingerprint({
      route: "POST /api/scans",
      actorId: "user-1",
      idempotencyKey: "key-1",
      payload: { b: 2, a: { y: true, x: "hi" } },
    });
    const f2 = computeRequestFingerprint({
      route: "POST /api/scans",
      actorId: "user-1",
      idempotencyKey: "key-1",
      payload: { a: { x: "hi", y: true }, b: 2 },
    });
    expect(f1.compositeKey).toBe(f2.compositeKey);
    expect(f1.payloadHash).toBe(f2.payloadHash);
  });

  it("classifies NEW_EXECUTION, IN_FLIGHT_CONFLICT (409), SAFE_REPLAY, and PAYLOAD_MISMATCH (422)", () => {
    const guard = new IdempotencyRequestGuard<{ scanId: string }>();

    const first = guard.acquireClassified({
      route: "POST /api/scans",
      actorId: "user-1",
      idempotencyKey: "idem-100",
      payload: { repo: "acme/api", pr: 12 },
    });
    expect(first.category).toBe("NEW_EXECUTION");
    expect(first.shouldExecute).toBe(true);

    const inflight = guard.acquireClassified({
      route: "POST /api/scans",
      actorId: "user-1",
      idempotencyKey: "idem-100",
      payload: { pr: 12, repo: "acme/api" },
    });
    expect(inflight.category).toBe("IN_FLIGHT_CONFLICT");
    expect(inflight.httpStatus).toBe(409);

    guard.complete(first.compositeKey!, 201, { scanId: "scan-9" });

    const replay = guard.acquireClassified({
      route: "POST /api/scans",
      actorId: "user-1",
      idempotencyKey: "idem-100",
      payload: { pr: 12, repo: "acme/api" },
    });
    expect(replay.category).toBe("SAFE_REPLAY");
    expect(replay.httpStatus).toBe(201);
    expect(replay.replayedBody).toEqual({ scanId: "scan-9" });

    const mismatch = guard.acquireClassified({
      route: "POST /api/scans",
      actorId: "user-1",
      idempotencyKey: "idem-100",
      payload: { repo: "acme/api", pr: 99 },
    });
    expect(mismatch.category).toBe("PAYLOAD_MISMATCH");
    expect(mismatch.httpStatus).toBe(422);

    expect(
      classifyIdempotencyOutcome({ outcome: "CONFLICT", reason: "Hash mismatch" }).httpStatus,
    ).toBe(422);
  });
});
