import { expect, it, vi } from "vitest";
import { acquireInstallationScanSlot } from "./installation-scan-capacity";

const slots = vi.hoisted(() => new Set<string>());

vi.mock("./fair-scheduler", () => ({ resolveInstallationConcurrencyLimit: () => 2 }));
vi.mock("./lock", () => ({
  acquireLock: async (key: string) => {
    if (slots.has(key)) return null;
    slots.add(key);
    return key;
  },
  startLockHeartbeat: () => ({ stop() {} }),
  releaseLock: async (key: string) => slots.delete(key),
}));

it("shares capacity across callers while keeping other installations eligible", async () => {
  const [first, second, excess] = await Promise.all([
    acquireInstallationScanSlot(42),
    acquireInstallationScanSlot("42"),
    acquireInstallationScanSlot(42),
  ]);
  expect(first).toBeTypeOf("function");
  expect(second).toBeTypeOf("function");
  expect(excess).toBeNull();
  const other = await acquireInstallationScanSlot(43);
  expect(other).toBeTypeOf("function");
  await first?.();
  const replacement = await acquireInstallationScanSlot(42);
  expect(replacement).toBeTypeOf("function");
  await Promise.all([second?.(), other?.(), replacement?.()]);
  expect(slots.size).toBe(0);
});
