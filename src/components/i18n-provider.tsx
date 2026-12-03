"use client";

import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import {
  DEFAULT_LOCALE,
  LOCALE_COOKIE_NAME,
  LOCALE_STORAGE_KEY,
  isSupportedLocale,
  normalizeLocale,
  type Locale,
} from "@/lib/i18n/config";
import { createTranslator, type TranslationParams } from "@/lib/i18n/messages";

interface I18nContextValue {
  locale: Locale;
  setLocale: (nextLocale: Locale) => Promise<void>;
  t: (key: string, params?: TranslationParams) => string;
  isUpdating: boolean;
}

const defaultTranslate = createTranslator(DEFAULT_LOCALE);

const I18nContext = createContext<I18nContextValue>({
  locale: DEFAULT_LOCALE,
  setLocale: async () => {},
  t: defaultTranslate,
  isUpdating: false,
});

function persistClientLocale(locale: Locale) {
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
    } catch {
      // Ignore storage quota errors in restricted browser contexts
    }
  }
  if (typeof document !== "undefined") {
    document.documentElement.lang = locale;
    document.cookie = `${LOCALE_COOKIE_NAME}=${locale}; path=/; max-age=31536000; SameSite=Lax`;
  }
}

export function I18nProvider({
  initialLocale = DEFAULT_LOCALE,
  children,
}: {
  initialLocale?: Locale | string | null;
  children: React.ReactNode;
}) {
  const router = useRouter();
  const [locale, setLocaleState] = useState<Locale>(() => normalizeLocale(initialLocale));
  const [isUpdating, setIsUpdating] = useState(false);

  // Keep <html lang="..."> synced with the active client locale without reloading
  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.lang = locale;
    }
  }, [locale]);

  const setLocale = useCallback(
    async (nextLocale: Locale) => {
      const normalized = normalizeLocale(nextLocale);
      if (!isSupportedLocale(normalized)) return;

      // Update React state immediately so the UI re-renders without a full reload
      setLocaleState(normalized);
      persistClientLocale(normalized);

      setIsUpdating(true);
      try {
        await fetch("/api/preferences/locale", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ locale: normalized }),
        });
        if (typeof (router as { refresh?: () => void })?.refresh === "function") {
          (router as { refresh: () => void }).refresh();
        }
      } catch {
        // Client cookie + state remain updated even if offline/mocked
      } finally {
        setIsUpdating(false);
      }
    },
    [router],
  );

  const t = useMemo(() => createTranslator(locale), [locale]);

  const value = useMemo<I18nContextValue>(
    () => ({ locale, setLocale, t, isUpdating }),
    [locale, setLocale, t, isUpdating],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  return useContext(I18nContext);
}

export function useLocale(): Locale {
  return useContext(I18nContext).locale;
}

/**
 * React hook returning a translator scoped optionally to a message namespace.
 * Falls back cleanly to English defaults when rendered outside `<I18nProvider>`
 * (for example, in isolated component tests).
 */
export function useTranslations(namespace?: string) {
  const { locale } = useContext(I18nContext);
  return useMemo(() => createTranslator(locale, namespace), [locale, namespace]);
}
