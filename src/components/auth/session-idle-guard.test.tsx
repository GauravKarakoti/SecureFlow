/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import * as nextAuth from "next-auth/react";
import {
  IDLE_CHANNEL_NAME,
  LAST_ACTIVITY_STORAGE_KEY,
  SessionIdleGuard,
} from "./session-idle-guard";

vi.mock("next-auth/react", () => ({
  useSession: vi.fn(),
  signOut: vi.fn(),
}));

class MockBroadcastChannel {
  static instances: MockBroadcastChannel[] = [];
  name: string;
  onmessage: ((event: MessageEvent) => void) | null = null;
  postedMessages: unknown[] = [];
  closed = false;

  constructor(name: string) {
    this.name = name;
    MockBroadcastChannel.instances.push(this);
  }

  postMessage(message: unknown) {
    this.postedMessages.push(message);
    for (const peer of MockBroadcastChannel.instances) {
      if (peer !== this && !peer.closed && peer.name === this.name && peer.onmessage) {
        peer.onmessage({ data: message } as MessageEvent);
      }
    }
  }

  close() {
    this.closed = true;
    MockBroadcastChannel.instances = MockBroadcastChannel.instances.filter((item) => item !== this);
  }
}

describe("SessionIdleGuard (#2542)", () => {
  const originalBroadcastChannel = globalThis.BroadcastChannel;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-07T12:00:00.000Z"));
    vi.clearAllMocks();
    MockBroadcastChannel.instances = [];
    (globalThis as any).BroadcastChannel = MockBroadcastChannel;
    try {
      window.localStorage.clear();
    } catch {
      // Ignore if localStorage unavailable
    }

    vi.mocked(nextAuth.useSession).mockReturnValue({
      data: {
        user: { id: "user-1", name: "Security Lead" },
        expires: "2099-01-01T00:00:00.000Z",
      } as any,
      status: "authenticated",
      update: vi.fn(),
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    (globalThis as any).BroadcastChannel = originalBroadcastChannel;
  });

  it("does not show warning or sign out when unauthenticated", () => {
    vi.mocked(nextAuth.useSession).mockReturnValue({
      data: null,
      status: "unauthenticated",
      update: vi.fn(),
    });

    render(<SessionIdleGuard idleTimeoutMs={10_000} warningDurationMs={4_000} />);

    act(() => {
      vi.advanceTimersByTime(20_000);
    });

    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(nextAuth.signOut).not.toHaveBeenCalled();
  });

  it("shows countdown warning dialog shortly before sign-out, focuses Stay signed in, and signs out when expired", () => {
    render(<SessionIdleGuard idleTimeoutMs={10_000} warningDurationMs={4_000} />);

    act(() => {
      vi.advanceTimersByTime(5_900);
    });
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();

    act(() => {
      vi.advanceTimersByTime(100);
    });
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();
    expect(screen.getByTestId("idle-countdown")).toHaveTextContent("4");
    expect(document.activeElement).toBe(screen.getByTestId("idle-stay-signed-in-button"));

    act(() => {
      vi.advanceTimersByTime(1_000);
    });
    expect(screen.getByTestId("idle-countdown")).toHaveTextContent("3");
    expect(nextAuth.signOut).not.toHaveBeenCalled();

    act(() => {
      vi.advanceTimersByTime(3_000);
    });
    expect(nextAuth.signOut).toHaveBeenCalledTimes(1);
    expect(nextAuth.signOut).toHaveBeenCalledWith({ callbackUrl: "/login?reason=idle" });
  });

  it("resets the idle timer on local user activity before warning opens", () => {
    render(<SessionIdleGuard idleTimeoutMs={10_000} warningDurationMs={4_000} />);

    act(() => {
      vi.advanceTimersByTime(5_000);
    });

    act(() => {
      vi.setSystemTime(new Date("2026-12-07T12:00:05.000Z"));
      fireEvent.keyDown(window, { key: "Tab" });
    });

    // 4 seconds after activity (9s total) dialog must still remain closed
    act(() => {
      vi.advanceTimersByTime(4_000);
    });
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();

    // 6 seconds after activity (4s before the new 10s expiry) warning opens
    act(() => {
      vi.advanceTimersByTime(2_000);
    });
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();
  });

  it("extends the session when clicking Stay signed in or pressing Escape", () => {
    render(<SessionIdleGuard idleTimeoutMs={10_000} warningDurationMs={4_000} />);

    act(() => {
      vi.advanceTimersByTime(6_000);
    });
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();

    act(() => {
      vi.setSystemTime(new Date("2026-12-07T12:00:06.000Z"));
      fireEvent.click(screen.getByTestId("idle-stay-signed-in-button"));
    });

    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();

    // Re-opens after full warningDelay (6s) from the extension
    act(() => {
      vi.advanceTimersByTime(6_000);
    });
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();

    // Pressing Escape is also keyboard-accessible to stay signed in
    act(() => {
      vi.setSystemTime(new Date("2026-12-07T12:00:12.000Z"));
      fireEvent.keyDown(screen.getByRole("alertdialog"), { key: "Escape" });
    });
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(nextAuth.signOut).not.toHaveBeenCalled();
  });

  it("signs out immediately when clicking Sign out now", () => {
    render(<SessionIdleGuard idleTimeoutMs={10_000} warningDurationMs={4_000} />);

    act(() => {
      vi.advanceTimersByTime(6_000);
    });

    act(() => {
      fireEvent.click(screen.getByTestId("idle-sign-out-button"));
    });

    expect(nextAuth.signOut).toHaveBeenCalledTimes(1);
    expect(nextAuth.signOut).toHaveBeenCalledWith({ callbackUrl: "/login?reason=idle" });
  });

  it("extends session and closes warning when activity arrives from another tab via BroadcastChannel or storage", () => {
    render(<SessionIdleGuard idleTimeoutMs={10_000} warningDurationMs={4_000} />);

    act(() => {
      vi.advanceTimersByTime(6_000);
    });
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();

    // Simulate another tab sending activity via BroadcastChannel
    const otherTabChannel = new MockBroadcastChannel(IDLE_CHANNEL_NAME);
    act(() => {
      otherTabChannel.postMessage({
        type: "activity",
        timestamp: Date.now() + 6_000,
      });
    });

    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(nextAuth.signOut).not.toHaveBeenCalled();

    // Advance 6s again so warning re-appears
    act(() => {
      vi.advanceTimersByTime(6_000);
    });
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();

    // Simulate another tab extending session via localStorage storage event fallback
    const StorageEventCtor = window.StorageEvent || globalThis.StorageEvent;
    act(() => {
      window.dispatchEvent(
        new StorageEventCtor("storage", {
          key: LAST_ACTIVITY_STORAGE_KEY,
          newValue: String(Date.now() + 12_000),
        }),
      );
    });

    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(nextAuth.signOut).not.toHaveBeenCalled();
    otherTabChannel.close();
  });

  it("signs out current tab when another tab broadcasts idle signout", () => {
    render(<SessionIdleGuard idleTimeoutMs={10_000} warningDurationMs={4_000} />);

    const otherTabChannel = new MockBroadcastChannel(IDLE_CHANNEL_NAME);
    act(() => {
      otherTabChannel.postMessage({
        type: "signout",
        timestamp: Date.now(),
      });
    });

    expect(nextAuth.signOut).toHaveBeenCalledTimes(1);
    expect(nextAuth.signOut).toHaveBeenCalledWith({ callbackUrl: "/login?reason=idle" });
    otherTabChannel.close();
  });
});
