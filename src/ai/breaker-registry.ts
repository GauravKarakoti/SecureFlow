import { CircuitState, type CircuitBreaker } from "@/lib/utils/circuit-breaker";

/** Registry key for the shared ArmorIQ control-plane breaker. */
export const ARMORIQ_BREAKER_KEY = "armoriq:control-plane";

/**
 * Shared in-memory registry of model/control-plane circuit breakers so pure
 * inspection helpers can read breaker state without importing Redis or env startup checks.
 */
export const modelCircuitBreakers = new Map<string, CircuitBreaker>();

/**
 * Checks whether the ArmorIQ control-plane circuit breaker is currently open.
 */
export function isArmorIQBreakerOpen(): boolean {
  try {
    const breaker = modelCircuitBreakers.get(ARMORIQ_BREAKER_KEY);
    return breaker?.getState() === CircuitState.OPEN;
  } catch {
    return false;
  }
}
