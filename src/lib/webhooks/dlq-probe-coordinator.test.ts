import { afterEach, describe, expect, it } from "vitest";
import {
  clearCircuitBreakerRegistry,
  getCircuitBreaker,
} from "./circuit-breaker";
import {
  evaluateEndpointCircuitGate,
  recordDlqDeliveryOutcome,
} from "./dlq-probe-coordinator";
import { scheduleDlqRedelivery } from "./dlq-scheduler";

describe("dlq-probe-coordinator (#2813)", () => {
  afterEach(() => {
    clearCircuitBreakerRegistry();
  });

  it("trips circuit on consecutive 5xx failures and probes HALF_OPEN recovery", async () => {
    let nowMs = 1_000_000;
    const url = "https://hooks.partner.test/events";
    getCircuitBreaker(url, {
      failureThreshold: 2,
      cooldownMs: 5_000,
      successThreshold: 1,
      now: () => nowMs,
    });

    expect(recordDlqDeliveryOutcome(url, false)).toBe("CLOSED");
    expect(recordDlqDeliveryOutcome(url, false)).toBe("OPEN");

    const blocked = scheduleDlqRedelivery(
      {
        id: "dlq-1",
        webhookId: "wh-1",
        attempts: 1,
        statusCode: 503,
        circuitBroken: false,
      },
      { endpointUrl: url, nowMs },
    );
    expect(blocked.action).toBe("TRIP_ENDPOINT_CIRCUIT");

    // Advance past cooldown -> HALF_OPEN canary probe allowed
    nowMs += 6_000;
    const gate = evaluateEndpointCircuitGate(url);
    expect(gate.circuitState).toBe("HALF_OPEN");
    expect(gate.isHalfOpenProbe).toBe(true);

    const probe = scheduleDlqRedelivery(
      {
        id: "dlq-1",
        webhookId: "wh-1",
        attempts: 1,
        statusCode: 503,
        circuitBroken: false,
      },
      { endpointUrl: url, nowMs },
    );
    expect(probe.action).toBe("SCHEDULE_RETRY");
    expect(probe.reason).toContain("HALF_OPEN");

    expect(recordDlqDeliveryOutcome(url, true)).toBe("CLOSED");
  });

  it("quarantines permanent 4xx poison-pill deliveries immediately", () => {
    const decision = scheduleDlqRedelivery(
      {
        id: "dlq-400",
        webhookId: "wh-1",
        attempts: 0,
        statusCode: 400,
        circuitBroken: false,
      },
      { endpointUrl: "https://hooks.partner.test/events" },
    );
    expect(decision.action).toBe("QUARANTINE_POISON");
    expect(decision.delayMs).toBe(0);
  });
});
