"use client";

import React, { createContext, useContext, useMemo, useState, useSyncExternalStore } from "react";
import {
  getBrowserTimeZone,
  normalizePreferredTimezone,
  resolveEffectiveTimeZone,
} from "@/lib/timezone";

export interface TimezoneContextValue {
  preferredTimezone: string | null;
  effectiveTimezone: string;
  browserTimezone: string;
  setPreferredTimezone: (tz: string | null) => void;
}

const emptySubscribe = () => () => {};

const TimezoneContext = createContext<TimezoneContextValue | null>(null);

export function TimezoneProvider({
  initialTimezone = null,
  children,
}: {
  initialTimezone?: string | null;
  children: React.ReactNode;
}) {
  const [preferredTimezone, setPreferredTimezoneState] = useState<string | null>(() =>
    normalizePreferredTimezone(initialTimezone),
  );
  const mounted = useSyncExternalStore(
    emptySubscribe,
    () => true,
    () => false,
  );

  const browserTimezone = mounted ? getBrowserTimeZone() : "UTC";
  const effectiveTimezone = preferredTimezone ?? browserTimezone;

  const value = useMemo<TimezoneContextValue>(
    () => ({
      preferredTimezone,
      effectiveTimezone,
      browserTimezone,
      setPreferredTimezone: (next) => setPreferredTimezoneState(normalizePreferredTimezone(next)),
    }),
    [preferredTimezone, effectiveTimezone, browserTimezone],
  );

  return <TimezoneContext.Provider value={value}>{children}</TimezoneContext.Provider>;
}

export function useTimezone(): TimezoneContextValue {
  const ctx = useContext(TimezoneContext);
  const mounted = useSyncExternalStore(
    emptySubscribe,
    () => true,
    () => false,
  );

  if (ctx) {
    return ctx;
  }

  const browserTimezone = mounted ? getBrowserTimeZone() : "UTC";
  return {
    preferredTimezone: null,
    effectiveTimezone: resolveEffectiveTimeZone(mounted ? null : "UTC"),
    browserTimezone,
    setPreferredTimezone: () => {},
  };
}
