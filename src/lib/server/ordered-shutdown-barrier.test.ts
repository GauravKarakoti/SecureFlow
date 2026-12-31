import { describe, expect, it } from "vitest";
import { executeOrderedShutdownSequence } from "./shutdown";
import { executeWorkerDrainBarrier } from "../queue/shutdown";

describe("ordered-shutdown-barrier", () => {
  it("executes shutdown hooks strictly in ingress -> workers -> telemetry -> storage order", async () => {
    const executionOrder: string[] = [];
    const report = await executeOrderedShutdownSequence(
      [
        { phase: "storage", name: "close-db", run: () => void executionOrder.push("storage") },
        { phase: "ingress", name: "stop-http", run: () => void executionOrder.push("ingress") },
        {
          phase: "telemetry",
          name: "flush-otel",
          run: () => void executionOrder.push("telemetry"),
        },
        { phase: "workers", name: "drain-jobs", run: () => void executionOrder.push("workers") },
      ],
      2000,
    );

    expect(executionOrder).toEqual(["ingress", "workers", "telemetry", "storage"]);
    expect(report.completedCleanly).toBe(true);
    expect(report.acceptingAdmissions).toBe(false);
  });

  it("enforces hard timeout barrier and isolates worker errors via queue/shutdown", async () => {
    const report = await executeWorkerDrainBarrier(
      [
        {
          name: "hung-worker",
          run: () => new Promise<void>(() => {}),
        },
        {
          name: "failing-flush",
          run: () => {
            throw new Error("flush failed");
          },
        },
      ],
      50,
    );

    expect(report.completedCleanly).toBe(false);
    expect(report.timedOutPhases).toContain("workers");
    expect(report.hookResults.some((h) => h.status === "TIMED_OUT")).toBe(true);
  });
});
