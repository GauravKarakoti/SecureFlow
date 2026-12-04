import { resolveInstallationConcurrencyLimit } from "./fair-scheduler";
import { acquireLock, releaseLock, startLockHeartbeat } from "./lock";

const SLOT_LEASE_MS = 60_000;
export const INSTALLATION_SLOT_RETRY_MS = 5_000;

/** Renew this Redis lease until the scan finishes, or let it expire if the worker stops. */
export async function acquireInstallationScanSlot(
  installationId: string | number,
): Promise<(() => Promise<void>) | null> {
  const limit = resolveInstallationConcurrencyLimit();
  for (let slot = 0; slot < limit; slot++) {
    const key = `installation-scan:${installationId}:${slot}`;
    const token = await acquireLock(key, SLOT_LEASE_MS);
    if (!token) continue;
    const heartbeat = startLockHeartbeat(key, token, SLOT_LEASE_MS);
    return async () => {
      heartbeat.stop();
      await releaseLock(key, token);
    };
  }
  return null;
}
