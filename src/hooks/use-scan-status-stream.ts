"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { ScanStatusEvent } from "@/lib/scan-status-events";

export type ScanStreamConnectionState =
  "idle" | "connecting" | "connected" | "reconnecting" | "manual_fallback";

export interface UseScanStatusStreamOptions {
  enabled?: boolean;
  url?: string;
  baseDelayMs?: number;
  maxDelayMs?: number;
  maxReconnectAttempts?: number;
  onEvent?: (event: ScanStatusEvent) => void;
}

export interface UseScanStatusStreamResult {
  connectionState: ScanStreamConnectionState;
  retryAttempt: number;
  manualRefresh: (onRefresh?: () => void) => void;
}

interface StreamConfig {
  url: string;
  baseDelayMs: number;
  maxDelayMs: number;
  maxReconnectAttempts: number;
}

type EventListener = (event: ScanStatusEvent) => void;
type StateListener = (state: ScanStreamConnectionState, retryAttempt: number) => void;

const DEFAULT_CONFIG: StreamConfig = {
  url: "/api/scans/stream",
  baseDelayMs: 1_000,
  maxDelayMs: 30_000,
  maxReconnectAttempts: 5,
};

const MAX_SEEN_EVENT_IDS = 200;

interface SingletonState {
  eventSource: EventSource | null;
  refCount: number;
  connectionState: ScanStreamConnectionState;
  retryAttempt: number;
  reconnectTimer: ReturnType<typeof setTimeout> | null;
  config: StreamConfig;
  eventListeners: Set<EventListener>;
  stateListeners: Set<StateListener>;
  seenEventIds: Set<string>;
}

const shared: SingletonState = {
  eventSource: null,
  refCount: 0,
  connectionState: "idle",
  retryAttempt: 0,
  reconnectTimer: null,
  config: { ...DEFAULT_CONFIG },
  eventListeners: new Set(),
  stateListeners: new Set(),
  seenEventIds: new Set(),
};

export function computeBackoffDelay(
  attempt: number,
  baseDelayMs = DEFAULT_CONFIG.baseDelayMs,
  maxDelayMs = DEFAULT_CONFIG.maxDelayMs,
): number {
  const exponent = Math.max(0, attempt - 1);
  return Math.min(maxDelayMs, baseDelayMs * 2 ** exponent);
}

function notifyState(state: ScanStreamConnectionState, retryAttempt = shared.retryAttempt): void {
  shared.connectionState = state;
  shared.retryAttempt = retryAttempt;
  for (const listener of shared.stateListeners) {
    listener(state, retryAttempt);
  }
}

function recordSeenEventId(eventId: string): boolean {
  if (!eventId) return false;
  if (shared.seenEventIds.has(eventId)) return true;
  if (shared.seenEventIds.size >= MAX_SEEN_EVENT_IDS) {
    const oldest = shared.seenEventIds.values().next().value;
    if (oldest) shared.seenEventIds.delete(oldest);
  }
  shared.seenEventIds.add(eventId);
  return false;
}

function clearReconnectTimer(): void {
  if (shared.reconnectTimer !== null) {
    clearTimeout(shared.reconnectTimer);
    shared.reconnectTimer = null;
  }
}

function closeActiveEventSource(): void {
  if (shared.eventSource) {
    shared.eventSource.onopen = null;
    shared.eventSource.onmessage = null;
    shared.eventSource.onerror = null;
    shared.eventSource.close();
    shared.eventSource = null;
  }
}

function openSharedStream(): void {
  if (typeof EventSource === "undefined" || shared.refCount <= 0) {
    return;
  }
  if (shared.eventSource) {
    return;
  }

  clearReconnectTimer();
  notifyState("connecting", shared.retryAttempt);

  const es = new EventSource(shared.config.url);
  shared.eventSource = es;

  es.onopen = () => {
    if (shared.eventSource !== es) return;
    notifyState("connected", 0);
  };

  es.onmessage = (msg: MessageEvent) => {
    if (shared.eventSource !== es || typeof msg.data !== "string") return;
    try {
      const parsed = JSON.parse(msg.data) as { type?: string; event?: ScanStatusEvent };
      if (parsed.type === "connected") {
        notifyState("connected", 0);
        return;
      }
      if (parsed.type === "scan_status" && parsed.event) {
        if (shared.connectionState !== "connected" || shared.retryAttempt !== 0) {
          notifyState("connected", 0);
        }
        if (recordSeenEventId(parsed.event.eventId)) {
          return;
        }
        for (const listener of shared.eventListeners) {
          listener(parsed.event);
        }
      }
    } catch {
      // Ignore malformed SSE payload
    }
  };

  es.onerror = () => {
    if (shared.eventSource !== es) return;
    closeActiveEventSource();

    if (shared.refCount <= 0) {
      notifyState("idle", 0);
      return;
    }

    const nextAttempt = shared.retryAttempt + 1;
    if (nextAttempt > shared.config.maxReconnectAttempts) {
      notifyState("manual_fallback", nextAttempt);
      return;
    }

    notifyState("reconnecting", nextAttempt);
    const delay = computeBackoffDelay(
      nextAttempt,
      shared.config.baseDelayMs,
      shared.config.maxDelayMs,
    );
    clearReconnectTimer();
    shared.reconnectTimer = setTimeout(() => {
      shared.reconnectTimer = null;
      if (shared.refCount > 0 && !shared.eventSource) {
        openSharedStream();
      }
    }, delay);
  };
}

function subscribeConsumer(
  onEvent: EventListener,
  onState: StateListener,
  config: StreamConfig,
): () => void {
  shared.refCount += 1;
  shared.config = config;
  shared.eventListeners.add(onEvent);
  shared.stateListeners.add(onState);

  if (shared.eventSource || shared.reconnectTimer || shared.connectionState === "manual_fallback") {
    onState(shared.connectionState, shared.retryAttempt);
  } else {
    openSharedStream();
  }

  return () => {
    shared.eventListeners.delete(onEvent);
    shared.stateListeners.delete(onState);
    shared.refCount = Math.max(0, shared.refCount - 1);

    if (shared.refCount === 0) {
      clearReconnectTimer();
      closeActiveEventSource();
      shared.connectionState = "idle";
      shared.retryAttempt = 0;
    }
  };
}

export function triggerManualRefresh(onRefresh?: () => void): void {
  onRefresh?.();
  clearReconnectTimer();
  shared.retryAttempt = 0;
  if (shared.refCount > 0 && !shared.eventSource) {
    openSharedStream();
  }
}

export function resetScanStatusStreamForTesting(): void {
  clearReconnectTimer();
  closeActiveEventSource();
  shared.refCount = 0;
  shared.connectionState = "idle";
  shared.retryAttempt = 0;
  shared.config = { ...DEFAULT_CONFIG };
  shared.eventListeners.clear();
  shared.stateListeners.clear();
  shared.seenEventIds.clear();
}

export function useScanStatusStream(
  options: UseScanStatusStreamOptions = {},
): UseScanStatusStreamResult {
  const {
    enabled = true,
    url = DEFAULT_CONFIG.url,
    baseDelayMs = DEFAULT_CONFIG.baseDelayMs,
    maxDelayMs = DEFAULT_CONFIG.maxDelayMs,
    maxReconnectAttempts = DEFAULT_CONFIG.maxReconnectAttempts,
    onEvent,
  } = options;

  const onEventRef = useRef(onEvent);

  useEffect(() => {
    onEventRef.current = onEvent;
  }, [onEvent]);

  const [connectionState, setConnectionState] = useState<ScanStreamConnectionState>(
    () => shared.connectionState,
  );
  const [retryAttempt, setRetryAttempt] = useState<number>(() => shared.retryAttempt);

  useEffect(() => {
    if (!enabled || typeof EventSource === "undefined") {
      return;
    }

    const handleEvent: EventListener = (event) => {
      onEventRef.current?.(event);
    };
    const handleState: StateListener = (state, attempt) => {
      setConnectionState(state);
      setRetryAttempt(attempt);
    };

    return subscribeConsumer(handleEvent, handleState, {
      url,
      baseDelayMs,
      maxDelayMs,
      maxReconnectAttempts,
    });
  }, [enabled, url, baseDelayMs, maxDelayMs, maxReconnectAttempts]);

  const manualRefresh = useCallback((onRefresh?: () => void) => {
    triggerManualRefresh(onRefresh);
  }, []);

  return {
    connectionState,
    retryAttempt,
    manualRefresh,
  };
}
