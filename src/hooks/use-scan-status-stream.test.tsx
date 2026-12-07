/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, act, screen, fireEvent } from "@testing-library/react";
import React from "react";
import {
  useScanStatusStream,
  computeBackoffDelay,
  resetScanStatusStreamForTesting,
} from "./use-scan-status-stream";
import type { ScanStatusEvent } from "@/lib/scan-status-events";

class MockEventSource {
  static instances: MockEventSource[] = [];

  url: string;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  closed = false;

  constructor(url: string) {
    this.url = url;
    MockEventSource.instances.push(this);
  }

  close() {
    this.closed = true;
  }

  emitOpen() {
    this.onopen?.(new Event("open"));
  }

  emitMessage(data: unknown) {
    this.onmessage?.(new MessageEvent("message", { data: JSON.stringify(data) }));
  }

  emitError() {
    this.onerror?.(new Event("error"));
  }
}

function StreamConsumer({
  id,
  onEvent,
  maxReconnectAttempts = 3,
  onRefresh,
}: {
  id: string;
  onEvent?: (event: ScanStatusEvent) => void;
  maxReconnectAttempts?: number;
  onRefresh?: () => void;
}) {
  const { connectionState, retryAttempt, manualRefresh } = useScanStatusStream({
    baseDelayMs: 1000,
    maxDelayMs: 10000,
    maxReconnectAttempts,
    onEvent,
  });

  return (
    <div data-testid={`consumer-${id}`}>
      <span data-testid={`state-${id}`}>{connectionState}</span>
      <span data-testid={`retry-${id}`}>{retryAttempt}</span>
      <button data-testid={`refresh-${id}`} onClick={() => manualRefresh(onRefresh)}>
        Refresh
      </button>
    </div>
  );
}

describe("useScanStatusStream (#2554)", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    MockEventSource.instances = [];
    (globalThis as any).EventSource = MockEventSource;
    resetScanStatusStreamForTesting();
  });

  afterEach(() => {
    resetScanStatusStreamForTesting();
    vi.useRealTimers();
    delete (globalThis as any).EventSource;
  });

  it("opens no more than one EventSource stream per tab across multiple mounted consumers", () => {
    const eventsA: ScanStatusEvent[] = [];
    const eventsB: ScanStatusEvent[] = [];

    const view = render(
      <>
        <StreamConsumer id="a" onEvent={(e) => eventsA.push(e)} />
        <StreamConsumer id="b" onEvent={(e) => eventsB.push(e)} />
      </>,
    );

    expect(MockEventSource.instances).toHaveLength(1);
    expect(MockEventSource.instances[0].url).toBe("/api/scans/stream");

    act(() => {
      MockEventSource.instances[0].emitOpen();
    });

    expect(screen.getByTestId("state-a").textContent).toBe("connected");
    expect(screen.getByTestId("state-b").textContent).toBe("connected");

    const sampleEvent: ScanStatusEvent = {
      eventId: "evt-1",
      type: "STARTED",
      repositoryId: "repo-1",
      repositoryFullName: "acme/api",
      prNumber: 12,
      pullRequestId: "pr-12",
      status: "SCANNING",
      timestamp: new Date().toISOString(),
    };

    act(() => {
      MockEventSource.instances[0].emitMessage({ type: "scan_status", event: sampleEvent });
      // Duplicate eventId should be deduplicated
      MockEventSource.instances[0].emitMessage({ type: "scan_status", event: sampleEvent });
    });

    expect(eventsA).toHaveLength(1);
    expect(eventsB).toHaveLength(1);

    // Unmounting both consumers closes the shared EventSource cleanly
    view.unmount();
    expect(MockEventSource.instances[0].closed).toBe(true);
  });

  it("reconnects with exponential backoff and falls back to manual refresh after max attempts", () => {
    expect(computeBackoffDelay(1, 1000, 10000)).toBe(1000);
    expect(computeBackoffDelay(2, 1000, 10000)).toBe(2000);
    expect(computeBackoffDelay(3, 1000, 10000)).toBe(4000);
    expect(computeBackoffDelay(4, 1000, 10000)).toBe(8000);
    expect(computeBackoffDelay(5, 1000, 10000)).toBe(10000);

    const onRefresh = vi.fn();
    render(<StreamConsumer id="solo" maxReconnectAttempts={2} onRefresh={onRefresh} />);
    expect(MockEventSource.instances).toHaveLength(1);

    // 1st error -> schedules retry #1 after 1000ms
    act(() => {
      MockEventSource.instances[0].emitError();
    });
    expect(MockEventSource.instances[0].closed).toBe(true);
    expect(screen.getByTestId("state-solo").textContent).toBe("reconnecting");
    expect(screen.getByTestId("retry-solo").textContent).toBe("1");

    act(() => {
      vi.advanceTimersByTime(999);
    });
    expect(MockEventSource.instances).toHaveLength(1);

    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(MockEventSource.instances).toHaveLength(2);

    // 2nd error -> schedules retry #2 after 2000ms
    act(() => {
      MockEventSource.instances[1].emitError();
    });
    expect(screen.getByTestId("state-solo").textContent).toBe("reconnecting");
    expect(screen.getByTestId("retry-solo").textContent).toBe("2");

    act(() => {
      vi.advanceTimersByTime(1999);
    });
    expect(MockEventSource.instances).toHaveLength(2);

    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(MockEventSource.instances).toHaveLength(3);

    // 3rd error exceeds maxReconnectAttempts (2) -> manual_fallback
    act(() => {
      MockEventSource.instances[2].emitError();
    });
    expect(screen.getByTestId("state-solo").textContent).toBe("manual_fallback");

    // No further automatic timers should open another stream
    act(() => {
      vi.advanceTimersByTime(60_000);
    });
    expect(MockEventSource.instances).toHaveLength(3);

    // Manual refresh triggers callback and re-opens the SSE stream
    fireEvent.click(screen.getByTestId("refresh-solo"));
    expect(onRefresh).toHaveBeenCalledTimes(1);
    expect(MockEventSource.instances).toHaveLength(4);
    expect(screen.getByTestId("state-solo").textContent).toBe("connecting");
    expect(screen.getByTestId("retry-solo").textContent).toBe("0");
  });

  it("resets retry backoff count once a reconnect succeeds", () => {
    render(<StreamConsumer id="recover" maxReconnectAttempts={3} />);

    act(() => {
      MockEventSource.instances[0].emitError();
    });
    expect(screen.getByTestId("retry-recover").textContent).toBe("1");

    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(MockEventSource.instances).toHaveLength(2);

    act(() => {
      MockEventSource.instances[1].emitOpen();
    });
    expect(screen.getByTestId("state-recover").textContent).toBe("connected");
    expect(screen.getByTestId("retry-recover").textContent).toBe("0");
  });
});
