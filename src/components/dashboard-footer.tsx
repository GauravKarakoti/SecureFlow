"use client";

import Link from "next/link";
import { getVersionInfo } from "@/lib/version";
import { useTranslations } from "@/components/i18n-provider";

export function DashboardFooter() {
  const { version, commit } = getVersionInfo();
  const t = useTranslations("footer");
  const shortCommit =
    commit && commit !== "development" && commit !== "unknown" ? commit.slice(0, 7) : null;

  return (
    <footer
      data-testid="dashboard-footer"
      className="border-t border-border/60 py-3 px-4 sm:px-8 text-xs text-muted-foreground flex flex-col sm:flex-row items-center justify-between gap-2 bg-background/50 backdrop-blur-sm"
    >
      <div className="flex items-center gap-2">
        <span className="font-medium text-foreground">{t("brand")}</span>
        <span aria-hidden="true">·</span>
        <span className="font-mono text-muted-foreground" data-testid="dashboard-version">
          v{version}
        </span>
        {shortCommit && (
          <span
            className="font-mono text-muted-foreground text-[11px]"
            title={`Commit SHA: ${commit}`}
          >
            ({shortCommit})
          </span>
        )}
      </div>

      <div className="flex items-center gap-4 text-xs text-muted-foreground">
        <Link
          href="https://secureflow-docs.netlify.app/rules"
          target="_blank"
          rel="noopener noreferrer"
          className="hover:text-foreground transition-colors"
        >
          {t("rulesReference")}
        </Link>
        <span>·</span>
        <Link
          href="https://secureflow-docs.netlify.app/data-handling"
          target="_blank"
          rel="noopener noreferrer"
          className="hover:text-foreground transition-colors"
        >
          {t("dataHandling")}
        </Link>
        <span>·</span>
        <Link
          href="https://github.com/GauravKarakoti/SecureFlow/blob/main/CHANGELOG.md"
          target="_blank"
          rel="noopener noreferrer"
          className="hover:text-foreground transition-colors"
        >
          {t("changelog")}
        </Link>
        <span>·</span>
        <Link
          href="/api/version"
          target="_blank"
          className="hover:text-foreground transition-colors font-mono"
        >
          {t("apiVersion")}
        </Link>
      </div>
    </footer>
  );
}
