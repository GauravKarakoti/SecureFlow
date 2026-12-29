export type ShutdownPhase = "ingress" | "workers" | "telemetry" | "storage";

export const SHUTDOWN_PHASE_ORDER: readonly ShutdownPhase[] = [
  "ingress",
  "workers",
  "telemetry",
  "storage",
];

export interface ShutdownHook {
  name: string;
  phase: ShutdownPhase;
  run: () => Promise<void> | void;
}

export interface ShutdownHookOutcome {
  name: string;
  phase: ShutdownPhase;
  status: "COMPLETED" | "ERROR" | "TIMED_OUT";
  error?: string;
}

export interface OrderedShutdownReport {
  completedCleanly: boolean;
  timedOutPhases: ShutdownPhase[];
  hookResults: ShutdownHookOutcome[];
  acceptingAdmissions: boolean;
}

export class OrderedShutdownCoordinator {
  private readonly hooksByPhase = new Map<ShutdownPhase, ShutdownHook[]>([
    ["ingress", []],
    ["workers", []],
    ["telemetry", []],
    ["storage", []],
  ]);
  private admitting = true;

  registerHook(hook: ShutdownHook): void {
    this.hooksByPhase.get(hook.phase)?.push(hook);
  }

  isAcceptingAdmissions(): boolean {
    return this.admitting;
  }

  async initiateShutdown(hardTimeoutMs = 5_000): Promise<OrderedShutdownReport> {
    this.admitting = false;
    const deadline = Date.now() + Math.max(20, hardTimeoutMs);
    const timedOutSet = new Set<ShutdownPhase>();
    const hookResults: ShutdownHookOutcome[] = [];

    for (const phase of SHUTDOWN_PHASE_ORDER) {
      const hooks = this.hooksByPhase.get(phase) ?? [];
      for (const hook of hooks) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          timedOutSet.add(phase);
          hookResults.push({ name: hook.name, phase, status: "TIMED_OUT" });
          continue;
        }

        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          await Promise.race([
            Promise.resolve(hook.run()),
            new Promise<never>((_resolve, reject) => {
              timer = setTimeout(() => reject(new Error("SHUTDOWN_HOOK_TIMEOUT")), remaining);
            }),
          ]);
          hookResults.push({ name: hook.name, phase, status: "COMPLETED" });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (msg === "SHUTDOWN_HOOK_TIMEOUT") {
            timedOutSet.add(phase);
            hookResults.push({ name: hook.name, phase, status: "TIMED_OUT" });
          } else {
            hookResults.push({ name: hook.name, phase, status: "ERROR", error: msg });
          }
        } finally {
          if (timer !== undefined) clearTimeout(timer);
        }
      }
    }

    const timedOutPhases = Array.from(timedOutSet);
    const completedCleanly =
      timedOutPhases.length === 0 && hookResults.every((r) => r.status === "COMPLETED");

    return {
      completedCleanly,
      timedOutPhases,
      hookResults,
      acceptingAdmissions: this.admitting,
    };
  }
}
