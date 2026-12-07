"use client";

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { signOut, useSession } from "next-auth/react";
import { Clock } from "lucide-react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import {
  DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS,
  DEFAULT_SESSION_IDLE_WARNING_SECONDS,
} from "@/lib/auth/idle-timeout";

export const IDLE_CHANNEL_NAME = "secureflow-session-idle";
export const LAST_ACTIVITY_STORAGE_KEY = "secureflow:session-last-activity";
export const SIGNOUT_STORAGE_KEY = "secureflow:session-signout";

const ACTIVITY_THROTTLE_MS = 1000;
const ACTIVITY_EVENTS = [
  "mousemove",
  "mousedown",
  "keydown",
  "scroll",
  "touchstart",
  "pointerdown",
] as const;

export interface SessionIdleGuardProps {
  idleTimeoutMs?: number;
  warningDurationMs?: number;
  signOutCallbackUrl?: string;
}

/**
 * Monitors dashboard user activity across browser tabs and shows a keyboard-accessible
 * countdown dialog shortly before automatically signing out idle sessions.
 */
export function SessionIdleGuard({
  idleTimeoutMs = DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS * 1000,
  warningDurationMs = DEFAULT_SESSION_IDLE_WARNING_SECONDS * 1000,
  signOutCallbackUrl = "/login?reason=idle",
}: SessionIdleGuardProps) {
  const { status } = useSession();
  const descriptionId = useId();

  const effectiveIdleMs = Math.max(2000, idleTimeoutMs);
  const effectiveWarningMs = Math.min(
    Math.max(1000, warningDurationMs),
    Math.max(1000, Math.floor(effectiveIdleMs / 2)),
  );
  const warningDelayMs = effectiveIdleMs - effectiveWarningMs;
  const totalWarningSeconds = Math.max(1, Math.ceil(effectiveWarningMs / 1000));

  const [warningOpen, setWarningOpen] = useState(false);
  const [remainingSeconds, setRemainingSeconds] = useState(totalWarningSeconds);

  const warningTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const countdownIntervalRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const warningOpenRef = useRef(false);
  const remainingSecondsRef = useRef(totalWarningSeconds);
  const signedOutRef = useRef(false);
  const lastActivityAtRef = useRef<number>(0);
  const lastBroadcastAtRef = useRef<number>(0);
  const channelRef = useRef<BroadcastChannel | null>(null);
  const stayButtonRef = useRef<HTMLButtonElement | null>(null);

  const clearAllTimers = useCallback(() => {
    if (warningTimerRef.current !== null) {
      clearTimeout(warningTimerRef.current);
      warningTimerRef.current = null;
    }
    if (countdownIntervalRef.current !== null) {
      clearInterval(countdownIntervalRef.current);
      countdownIntervalRef.current = null;
    }
  }, []);

  const broadcastMessage = useCallback((type: "activity" | "signout", timestamp: number) => {
    try {
      channelRef.current?.postMessage({ type, timestamp });
    } catch {
      // Ignore BroadcastChannel errors on closed/unsupported channels
    }
    try {
      const storageKey = type === "activity" ? LAST_ACTIVITY_STORAGE_KEY : SIGNOUT_STORAGE_KEY;
      window.localStorage.setItem(storageKey, String(timestamp));
    } catch {
      // Ignore localStorage quota/privacy-mode errors
    }
  }, []);

  const triggerSignOut = useCallback(
    (broadcast = true) => {
      if (signedOutRef.current) return;
      signedOutRef.current = true;
      warningOpenRef.current = false;
      setWarningOpen(false);
      clearAllTimers();

      if (broadcast) {
        broadcastMessage("signout", Date.now());
      }
      void signOut({ callbackUrl: signOutCallbackUrl });
    },
    [broadcastMessage, clearAllTimers, signOutCallbackUrl],
  );

  const startWarningCountdown = useCallback(
    (initialSeconds: number) => {
      if (signedOutRef.current) return;
      clearAllTimers();
      const clampedSeconds = Math.max(1, initialSeconds);
      remainingSecondsRef.current = clampedSeconds;
      warningOpenRef.current = true;
      setRemainingSeconds(clampedSeconds);
      setWarningOpen(true);

      countdownIntervalRef.current = setInterval(() => {
        const next = remainingSecondsRef.current - 1;
        remainingSecondsRef.current = Math.max(0, next);
        setRemainingSeconds(Math.max(0, next));
        if (next <= 0) {
          triggerSignOut(true);
        }
      }, 1000);
    },
    [clearAllTimers, triggerSignOut],
  );

  const scheduleWarningTimer = useCallback(() => {
    clearAllTimers();
    warningTimerRef.current = setTimeout(() => {
      startWarningCountdown(totalWarningSeconds);
    }, warningDelayMs);
  }, [clearAllTimers, startWarningCountdown, totalWarningSeconds, warningDelayMs]);

  const resetIdleTimer = useCallback(
    (options?: { broadcast?: boolean; throttle?: boolean; activityTimestamp?: number }) => {
      if (signedOutRef.current) return;
      const now = options?.activityTimestamp ?? Date.now();
      if (options?.throttle && now - lastBroadcastAtRef.current < ACTIVITY_THROTTLE_MS) {
        return;
      }

      lastActivityAtRef.current = now;
      if (warningOpenRef.current) {
        warningOpenRef.current = false;
        setWarningOpen(false);
      }

      scheduleWarningTimer();

      if (options?.broadcast) {
        lastBroadcastAtRef.current = now;
        broadcastMessage("activity", now);
      }
    },
    [broadcastMessage, scheduleWarningTimer],
  );

  const handleStaySignedIn = useCallback(() => {
    resetIdleTimer({ broadcast: true, throttle: false });
  }, [resetIdleTimer]);

  useEffect(() => {
    if (status !== "authenticated") {
      clearAllTimers();
      warningOpenRef.current = false;
      return;
    }

    signedOutRef.current = false;
    lastActivityAtRef.current = Date.now();
    scheduleWarningTimer();

    if (typeof BroadcastChannel !== "undefined") {
      try {
        const channel = new BroadcastChannel(IDLE_CHANNEL_NAME);
        channel.onmessage = (event: MessageEvent) => {
          const payload = event.data as { type?: string; timestamp?: number } | null;
          if (!payload || typeof payload !== "object") return;
          if (payload.type === "activity") {
            resetIdleTimer({
              broadcast: false,
              throttle: false,
              activityTimestamp:
                typeof payload.timestamp === "number" ? payload.timestamp : undefined,
            });
          } else if (payload.type === "signout") {
            triggerSignOut(false);
          }
        };
        channelRef.current = channel;
      } catch {
        channelRef.current = null;
      }
    }

    const handleActivity = () => {
      // Once the warning modal is visible, require explicit confirmation (or another tab's activity)
      if (warningOpenRef.current) return;
      resetIdleTimer({ broadcast: true, throttle: true });
    };

    const handleStorage = (event: StorageEvent) => {
      if (event.key === LAST_ACTIVITY_STORAGE_KEY && event.newValue) {
        const parsed = Number(event.newValue);
        resetIdleTimer({
          broadcast: false,
          throttle: false,
          activityTimestamp: Number.isFinite(parsed) ? parsed : undefined,
        });
      } else if (event.key === SIGNOUT_STORAGE_KEY && event.newValue) {
        triggerSignOut(false);
      }
    };

    const handleVisibilityChange = () => {
      if (typeof document === "undefined" || document.visibilityState !== "visible") return;
      if (signedOutRef.current) return;

      try {
        const stored = window.localStorage.getItem(LAST_ACTIVITY_STORAGE_KEY);
        if (stored) {
          const parsed = Number(stored);
          if (Number.isFinite(parsed) && parsed > lastActivityAtRef.current) {
            resetIdleTimer({ broadcast: false, throttle: false, activityTimestamp: parsed });
            return;
          }
        }
      } catch {
        // Ignore storage read errors
      }

      const elapsed = Date.now() - lastActivityAtRef.current;
      if (elapsed >= effectiveIdleMs) {
        triggerSignOut(true);
      } else if (elapsed >= warningDelayMs && !warningOpenRef.current) {
        startWarningCountdown(Math.max(1, Math.ceil((effectiveIdleMs - elapsed) / 1000)));
      }
    };

    for (const eventName of ACTIVITY_EVENTS) {
      window.addEventListener(eventName, handleActivity, { passive: true });
    }
    window.addEventListener("storage", handleStorage);
    document.addEventListener("visibilitychange", handleVisibilityChange);

    return () => {
      clearAllTimers();
      for (const eventName of ACTIVITY_EVENTS) {
        window.removeEventListener(eventName, handleActivity);
      }
      window.removeEventListener("storage", handleStorage);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      if (channelRef.current) {
        channelRef.current.close();
        channelRef.current = null;
      }
    };
  }, [
    clearAllTimers,
    effectiveIdleMs,
    resetIdleTimer,
    scheduleWarningTimer,
    startWarningCountdown,
    status,
    triggerSignOut,
    warningDelayMs,
  ]);

  if (status !== "authenticated") {
    return null;
  }

  return (
    <AlertDialog open={warningOpen}>
      <AlertDialogContent
        data-testid="session-idle-warning-dialog"
        aria-describedby={descriptionId}
        onOpenAutoFocus={(event) => {
          event.preventDefault();
          stayButtonRef.current?.focus();
        }}
        onEscapeKeyDown={(event) => {
          event.preventDefault();
          handleStaySignedIn();
        }}
      >
        <AlertDialogHeader>
          <AlertDialogTitle className="flex items-center gap-2">
            <Clock className="h-5 w-5 text-amber-500" aria-hidden="true" />
            Session expiring soon
          </AlertDialogTitle>
          <AlertDialogDescription id={descriptionId} data-testid="idle-warning-description">
            Your dashboard session has been idle. To protect findings and policies on shared
            machines, you will be signed out in{" "}
            <strong
              data-testid="idle-countdown"
              aria-live="off"
              className="font-semibold text-foreground tabular-nums"
            >
              {remainingSeconds}
            </strong>{" "}
            {remainingSeconds === 1 ? "second" : "seconds"}.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel
            type="button"
            onClick={() => triggerSignOut(true)}
            data-testid="idle-sign-out-button"
          >
            Sign out now
          </AlertDialogCancel>
          <AlertDialogAction
            ref={stayButtonRef}
            type="button"
            autoFocus
            onClick={handleStaySignedIn}
            data-testid="idle-stay-signed-in-button"
          >
            Stay signed in
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
