/**
 * DLQ redelivery coordinator with circuit-breaker half-open probing (#2813).
 */
import {
  getCircuitBreaker,
  type CircuitState,
} from "./circuit-breaker";

export interface EndpointCircuitGate {
  circuitState: CircuitState;
  allowDelivery: boolean;
  isHalfOpenProbe: boolean;
  reason: string;
}

export function evaluateEndpointCircuitGate(
  endpointUrl: string,
  options?: {
    failureThreshold?: number;
    cooldownMs?: number;
    successThreshold?: number;
  },
): EndpointCircuitGate {
  const breaker = getCircuitBreaker(endpointUrl, options);
  const state = breaker.getState();

  if (state === "OPEN") {
    return {
      circuitState: state,
      allowDelivery: false,
      isHalfOpenProbe: false,
      reason: "Endpoint circuit is OPEN; cooldown active.",
    };
  }

  if (state === "HALF_OPEN") {
    return {
      circuitState: state,
      allowDelivery: true,
      isHalfOpenProbe: true,
      reason: "Endpoint circuit is HALF_OPEN; allowing canary probe delivery.",
    };
  }

  return {
    circuitState: state,
    allowDelivery: true,
    isHalfOpenProbe: false,
    reason: "Endpoint circuit is CLOSED.",
  };
}

export function recordDlqDeliveryOutcome(
  endpointUrl: string,
  success: boolean,
): CircuitState {
  const breaker = getCircuitBreaker(endpointUrl);
  if (success) {
    breaker.recordSuccess();
  } else {
    breaker.recordFailure();
  }
  return breaker.getState();
}
