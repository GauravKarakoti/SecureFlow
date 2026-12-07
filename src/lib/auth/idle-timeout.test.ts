import { describe, it, expect } from "vitest";
import {
  DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS,
  DEFAULT_SESSION_IDLE_WARNING_SECONDS,
  resolveIdleTimeoutConfig,
} from "./idle-timeout";

describe("resolveIdleTimeoutConfig (#2542)", () => {
  it("uses safe defaults when no env variables are configured", () => {
    const config = resolveIdleTimeoutConfig({});
    expect(config).toEqual({
      idleTimeoutSeconds: DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS,
      warningSeconds: DEFAULT_SESSION_IDLE_WARNING_SECONDS,
      idleTimeoutMs: 30 * 60 * 1000,
      warningDurationMs: 60 * 1000,
    });
  });

  it("reads configured SESSION_IDLE_TIMEOUT_SECONDS and SESSION_IDLE_WARNING_SECONDS", () => {
    const config = resolveIdleTimeoutConfig({
      SESSION_IDLE_TIMEOUT_SECONDS: "900",
      SESSION_IDLE_WARNING_SECONDS: "45",
    });

    expect(config).toEqual({
      idleTimeoutSeconds: 900,
      warningSeconds: 45,
      idleTimeoutMs: 900_000,
      warningDurationMs: 45_000,
    });
  });

  it("falls back to NEXT_PUBLIC_* env variables when server-only variables are absent", () => {
    const config = resolveIdleTimeoutConfig({
      NEXT_PUBLIC_SESSION_IDLE_TIMEOUT_SECONDS: "600",
      NEXT_PUBLIC_SESSION_IDLE_WARNING_SECONDS: "30",
    });

    expect(config.idleTimeoutSeconds).toBe(600);
    expect(config.warningSeconds).toBe(30);
  });

  it("falls back safely to default timeout when configured value is invalid or below minimum", () => {
    expect(
      resolveIdleTimeoutConfig({
        SESSION_IDLE_TIMEOUT_SECONDS: "0",
      }).idleTimeoutSeconds,
    ).toBe(DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS);

    expect(
      resolveIdleTimeoutConfig({
        SESSION_IDLE_TIMEOUT_SECONDS: "5",
      }).idleTimeoutSeconds,
    ).toBe(DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS);

    expect(
      resolveIdleTimeoutConfig({
        SESSION_IDLE_TIMEOUT_SECONDS: "not-a-number",
      }).idleTimeoutSeconds,
    ).toBe(DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS);
  });

  it("clamps warning duration so active time always remains before warning", () => {
    const config = resolveIdleTimeoutConfig({
      SESSION_IDLE_TIMEOUT_SECONDS: "20",
      SESSION_IDLE_WARNING_SECONDS: "60",
    });

    expect(config.idleTimeoutSeconds).toBe(20);
    expect(config.warningSeconds).toBe(10);
    expect(config.warningDurationMs).toBe(10_000);
  });
});
