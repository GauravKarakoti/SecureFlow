import React from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ShieldAlert,
  CheckCircle2,
  ShieldCheck,
  ArrowRight,
  Info,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import type { PermissionAuditResult } from "@/lib/github/permissions-audit";

interface PermissionAuditBannerProps {
  auditResult?: {
    configured: boolean;
    error?: string | null;
    audit?: PermissionAuditResult | null;
  } | null;
  className?: string;
}

export default function PermissionAuditBanner({
  auditResult,
  className = "",
}: PermissionAuditBannerProps) {
  if (!auditResult || !auditResult.configured || !auditResult.audit) {
    if (auditResult?.error) {
      return (
        <div
          data-testid="permission-audit-banner"
          className={`p-4 rounded-xl border border-amber-500/30 bg-amber-500/10 text-amber-950 dark:text-amber-200 flex items-start gap-3 ${className}`}
        >
          <AlertTriangle
            className="w-5 h-5 text-amber-700 dark:text-amber-400 shrink-0 mt-0.5"
            aria-hidden="true"
          />
          <div className="flex-1 text-sm">
            <span className="font-semibold block mb-0.5">GitHub App Permissions Notice</span>
            <span className="text-xs text-amber-900 dark:text-amber-300/80">
              {auditResult.error}
            </span>
          </div>
        </div>
      );
    }
    return null;
  }

  const { audit } = auditResult;
  const hasMissing = audit.missingPermissions.length > 0;
  const hasExtra = audit.extraPermissions.length > 0;

  if (!hasMissing && !hasExtra) {
    return (
      <div
        data-testid="permission-audit-banner"
        className={`p-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-950 dark:text-emerald-200 flex items-center justify-between gap-4 ${className}`}
      >
        <div className="flex items-center gap-3">
          <ShieldCheck
            className="w-5 h-5 text-emerald-700 dark:text-emerald-400 shrink-0"
            aria-hidden="true"
          />
          <div>
            <div className="text-sm font-semibold text-emerald-950 dark:text-emerald-100 flex items-center gap-2">
              GitHub App Permissions Verified
              <Badge
                variant="outline"
                className="border-emerald-600/40 dark:border-emerald-500/40 text-emerald-800 dark:text-emerald-300 text-[10px] uppercase"
              >
                Least Privilege
              </Badge>
            </div>
            <p className="text-xs text-emerald-900 dark:text-emerald-300/80 mt-0.5">
              Granted permissions exactly match the minimal set required by active features.
            </p>
          </div>
        </div>
        <Link
          href="https://secureflow-docs.netlify.app/permissions"
          className="text-xs text-emerald-800 dark:text-emerald-400 hover:text-emerald-950 dark:hover:text-emerald-300 underline font-medium shrink-0 flex items-center gap-1"
        >
          View Matrix
          <ArrowRight className="w-3.5 h-3.5" />
        </Link>
      </div>
    );
  }

  return (
    <div
      data-testid="permission-audit-banner"
      className={`rounded-xl border p-5 space-y-4 ${
        hasMissing
          ? "border-rose-500/40 bg-rose-500/10 text-rose-200"
          : "border-amber-500/40 bg-amber-500/10 text-amber-200"
      } ${className}`}
    >
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          {hasMissing ? (
            <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          ) : (
            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          )}
          <div>
            <h3 className="font-semibold text-sm">
              {hasMissing
                ? "GitHub App Missing Required Permissions"
                : "GitHub App Holds Excess Permissions"}
            </h3>
            <p className="text-xs opacity-90 mt-0.5">
              {hasMissing
                ? "Some enabled features may silently fail because GitHub App permissions are missing or lower than required."
                : "The GitHub App has been granted more permissions than SecureFlow requires, widening potential risk."}
            </p>
          </div>
        </div>
        <Link
          href="https://secureflow-docs.netlify.app/permissions"
          className="text-xs underline font-medium hover:opacity-80 shrink-0 flex items-center gap-1"
        >
          Permissions Matrix
          <ArrowRight className="w-3.5 h-3.5" />
        </Link>
      </div>

      {hasMissing && (
        <div className="space-y-2 pt-2 border-t border-rose-500/20">
          <span className="text-xs font-semibold tracking-wider uppercase text-rose-300 block">
            Missing Permissions ({audit.missingPermissions.length})
          </span>
          <div className="grid gap-2 sm:grid-cols-2">
            {audit.missingPermissions.map((item) => (
              <div
                key={item.permission}
                data-testid={`missing-permission-${item.permission}`}
                className="p-2.5 rounded-lg bg-background/50 border border-rose-500/20 flex flex-col justify-between"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-foreground">
                    {item.permission}
                  </span>
                  <Badge variant="destructive" className="text-[10px] uppercase">
                    Requires {item.required}
                  </Badge>
                </div>
                <span className="text-[11px] text-muted-foreground mt-1">
                  Affects: {item.features.join(", ")}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {hasExtra && (
        <div className="space-y-2 pt-2 border-t border-amber-500/20">
          <span className="text-xs font-semibold tracking-wider uppercase text-amber-300 block">
            Extra Permissions ({audit.extraPermissions.length})
          </span>
          <div className="grid gap-2 sm:grid-cols-2">
            {audit.extraPermissions.map((item) => (
              <div
                key={item.permission}
                data-testid={`extra-permission-${item.permission}`}
                className="p-2.5 rounded-lg bg-background/50 border border-amber-500/20 flex flex-col justify-between"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-foreground">
                    {item.permission}
                  </span>
                  <Badge
                    variant={item.isHighRisk ? "destructive" : "secondary"}
                    className="text-[10px] uppercase"
                  >
                    {item.isHighRisk ? "High Risk: " : ""}Granted {item.granted}
                  </Badge>
                </div>
                <span className="text-[11px] text-muted-foreground mt-1">
                  Not used by any active feature. Consider revoking to enforce least privilege.
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
