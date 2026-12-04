"use client";

import React from "react";
import { Globe } from "lucide-react";
import { LOCALE_LABELS, SUPPORTED_LOCALES, type Locale } from "@/lib/i18n/config";
import { useI18n, useTranslations } from "@/components/i18n-provider";
import { cn } from "@/lib/utils";

export function LanguageSwitcher({
  className,
  compact = false,
}: {
  className?: string;
  compact?: boolean;
}) {
  const { locale, setLocale, isUpdating } = useI18n();
  const t = useTranslations("nav");

  const handleChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    void setLocale(e.target.value as Locale);
  };

  return (
    <div className={cn("inline-flex items-center gap-1.5", className)}>
      <Globe className="w-4 h-4 text-muted-foreground shrink-0" aria-hidden="true" />
      <select
        aria-label={t("languageLabel")}
        data-testid="language-switcher"
        value={locale}
        onChange={handleChange}
        disabled={isUpdating}
        className={cn(
          "h-9 min-h-[36px] rounded-md border border-white/10 bg-background/80 px-2 py-1 text-xs font-medium text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60 cursor-pointer",
          compact && "max-w-[110px]",
        )}
      >
        {SUPPORTED_LOCALES.map((loc) => (
          <option key={loc} value={loc}>
            {LOCALE_LABELS[loc]}
          </option>
        ))}
      </select>
    </div>
  );
}
