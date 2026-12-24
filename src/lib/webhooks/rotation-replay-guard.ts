export interface NonceWindowOptions {
  ttlMs?: number;
  maxEntries?: number;
}

export class WebhookReplayNonceWindow {
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly entries = new Map<string, number>();

  constructor(options: NonceWindowOptions = {}) {
    this.ttlMs = Math.max(1_000, options.ttlMs ?? 5 * 60_000);
    this.maxEntries = Math.max(10, options.maxEntries ?? 10_000);
  }

  pruneExpired(nowMs = Date.now()): number {
    let removed = 0;
    for (const [id, expiresAt] of this.entries) {
      if (expiresAt <= nowMs) {
        this.entries.delete(id);
        removed += 1;
      }
    }
    return removed;
  }

  has(deliveryId: string, nowMs = Date.now()): boolean {
    const exp = this.entries.get(deliveryId);
    if (exp === undefined) return false;
    if (exp <= nowMs) {
      this.entries.delete(deliveryId);
      return false;
    }
    return true;
  }

  record(deliveryId: string, nowMs = Date.now()): boolean {
    if (this.has(deliveryId, nowMs)) {
      return false;
    }
    if (this.entries.size >= this.maxEntries) {
      this.pruneExpired(nowMs);
    }
    while (this.entries.size >= this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest === undefined) break;
      this.entries.delete(oldest);
    }
    this.entries.set(deliveryId, nowMs + this.ttlMs);
    return true;
  }

  get size(): number {
    return this.entries.size;
  }

  clear(): void {
    this.entries.clear();
  }
}
