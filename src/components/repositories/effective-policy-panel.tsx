"use client";

import React, { useState, useTransition } from "react";
import { toast } from "sonner";
import {
  AlertTriangle,
  Building2,
  GitFork,
  Lock,
  RotateCcw,
  Shield,
  Sliders,
  Unlock,
} from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import {
  ORG_POLICY_SETTING_KEYS,
  type EffectivePolicySetting,
  type EffectiveRepositoryPolicy,
  type LockedOverrideAttempt,
  type OrgPolicySettingKey,
  type PolicyOrigin,
} from "@/lib/policies/org-inheritance";

interface EffectivePolicyPanelProps {
  repositoryId: string;
  initialPolicy: EffectiveRepositoryPolicy;
  canEdit?: boolean;
}

const ORIGIN_BADGE_CLASSES: Record<PolicyOrigin, string> = {
  organization: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  repository: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  default: "border-zinc-500/40 bg-zinc-500/10 text-zinc-300",
};

function formatSettingValue(value: unknown): string {
  if (Array.isArray(value)) {
    return value.length > 0 ? value.join(", ") : "None";
  }
  if (typeof value === "boolean") {
    return value ? "Enabled" : "Disabled";
  }
  return String(value ?? "Unset");
}

export function EffectivePolicyPanel({
  repositoryId,
  initialPolicy,
  canEdit = true,
}: EffectivePolicyPanelProps) {
  const [policy, setPolicy] = useState<EffectiveRepositoryPolicy>(initialPolicy);
  const [blockedReport, setBlockedReport] = useState<LockedOverrideAttempt[]>(
    initialPolicy.blockedAttempts ?? [],
  );
  const [isPending, startTransition] = useTransition();

  const settingsList = ORG_POLICY_SETTING_KEYS.map((key) => policy.settings[key]);

  const applySettingOverride = (key: OrgPolicySettingKey, nextValue: unknown) => {
    startTransition(async () => {
      try {
        const res = await fetch(
          `/api/repositories/${encodeURIComponent(repositoryId)}/effective-policy`,
          {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              settings: {
                [key]: nextValue,
              },
            }),
          },
        );
        const data = await res.json();
        if (res.ok && data.ok && data.effectivePolicy) {
          setPolicy(data.effectivePolicy);
          setBlockedReport(data.effectivePolicy.blockedAttempts ?? []);
          toast.success(
            nextValue === null
              ? `Reset "${policy.settings[key].label}" to inherited value.`
              : `Updated repository override for "${policy.settings[key].label}".`,
          );
        } else {
          if (Array.isArray(data.blockedAttempts) && data.blockedAttempts.length > 0) {
            setBlockedReport(data.blockedAttempts);
          }
          toast.error(data.error || "Failed to update repository policy override.");
        }
      } catch (err) {
        toast.error(
          err instanceof Error ? err.message : "Failed to update repository policy override.",
        );
      }
    });
  };

  const applyRuleOverride = (
    policyTemplateId: string,
    patch: { isActive?: boolean; reset?: boolean },
  ) => {
    startTransition(async () => {
      try {
        const res = await fetch(
          `/api/repositories/${encodeURIComponent(repositoryId)}/effective-policy`,
          {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              rules: [{ policyTemplateId, ...patch }],
            }),
          },
        );
        const data = await res.json();
        if (res.ok && data.ok && data.effectivePolicy) {
          setPolicy(data.effectivePolicy);
          setBlockedReport(data.effectivePolicy.blockedAttempts ?? []);
          toast.success("Updated repository policy rule inheritance.");
        } else {
          if (Array.isArray(data.blockedAttempts) && data.blockedAttempts.length > 0) {
            setBlockedReport(data.blockedAttempts);
          }
          toast.error(data.error || "Locked policy rule cannot be overridden.");
        }
      } catch (err) {
        toast.error(
          err instanceof Error ? err.message : "Failed to update repository policy rule.",
        );
      }
    });
  };

  const handleResetAll = () => {
    startTransition(async () => {
      try {
        const res = await fetch(
          `/api/repositories/${encodeURIComponent(repositoryId)}/effective-policy`,
          { method: "DELETE" },
        );
        const data = await res.json();
        if (res.ok && data.ok && data.effectivePolicy) {
          setPolicy(data.effectivePolicy);
          setBlockedReport([]);
          toast.success(
            "Cleared repository overrides. All settings now inherit from organization/defaults.",
          );
        } else {
          toast.error(data.error || "Failed to reset repository overrides.");
        }
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Failed to reset repository overrides.");
      }
    });
  };

  const orgCount = settingsList.filter((s) => s.origin === "organization").length;
  const repoCount = settingsList.filter((s) => s.origin === "repository").length;
  const defaultCount = settingsList.filter((s) => s.origin === "default").length;

  const renderControl = (setting: EffectivePolicySetting) => {
    if (setting.isLocked) {
      return (
        <span
          className="text-[11px] font-mono text-amber-400"
          data-testid={`locked-notice-${setting.key}`}
        >
          Locked by organization
        </span>
      );
    }

    if (typeof setting.value === "boolean") {
      return (
        <div className="flex items-center gap-2">
          {setting.origin === "repository" && (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={!canEdit || isPending}
              onClick={() => applySettingOverride(setting.key, null)}
              className="h-7 px-2 text-[11px] font-mono"
              data-testid={`reset-setting-${setting.key}`}
            >
              Inherit
            </Button>
          )}
          <Switch
            checked={setting.value}
            disabled={!canEdit || isPending}
            aria-label={`Override ${setting.label}`}
            onCheckedChange={(checked) => applySettingOverride(setting.key, checked)}
            data-testid={`override-switch-${setting.key}`}
          />
        </div>
      );
    }

    if (setting.key === "gateBlockOn" || setting.key === "gateReviewOn") {
      return (
        <div className="flex items-center gap-1.5">
          <select
            aria-label={`Override ${setting.label}`}
            disabled={!canEdit || isPending}
            value={String(setting.value)}
            onChange={(e) => applySettingOverride(setting.key, e.target.value)}
            className="h-7 rounded border border-white/15 bg-zinc-900 px-2 text-[11px] font-mono text-foreground"
            data-testid={`override-select-${setting.key}`}
          >
            {["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"].map((lvl) => (
              <option key={lvl} value={lvl}>
                {lvl}
              </option>
            ))}
          </select>
          {setting.origin === "repository" && (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={!canEdit || isPending}
              onClick={() => applySettingOverride(setting.key, null)}
              className="h-7 px-2 text-[11px] font-mono"
              data-testid={`reset-setting-${setting.key}`}
            >
              Inherit
            </Button>
          )}
        </div>
      );
    }

    if (setting.key === "minCommentConfidence" || setting.key === "minBlockingConfidence") {
      return (
        <div className="flex items-center gap-1.5">
          <select
            aria-label={`Override ${setting.label}`}
            disabled={!canEdit || isPending}
            value={String(setting.value)}
            onChange={(e) => applySettingOverride(setting.key, e.target.value)}
            className="h-7 rounded border border-white/15 bg-zinc-900 px-2 text-[11px] font-mono text-foreground"
            data-testid={`override-select-${setting.key}`}
          >
            {["HIGH", "MEDIUM", "LOW"].map((lvl) => (
              <option key={lvl} value={lvl}>
                {lvl}
              </option>
            ))}
          </select>
          {setting.origin === "repository" && (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={!canEdit || isPending}
              onClick={() => applySettingOverride(setting.key, null)}
              className="h-7 px-2 text-[11px] font-mono"
              data-testid={`reset-setting-${setting.key}`}
            >
              Inherit
            </Button>
          )}
        </div>
      );
    }

    return setting.origin === "repository" ? (
      <Button
        type="button"
        size="sm"
        variant="ghost"
        disabled={!canEdit || isPending}
        onClick={() => applySettingOverride(setting.key, null)}
        className="h-7 px-2 text-[11px] font-mono"
        data-testid={`reset-setting-${setting.key}`}
      >
        Inherit
      </Button>
    ) : (
      <span className="text-[11px] font-mono text-muted-foreground">Inherited</span>
    );
  };

  return (
    <Card className="bg-card/60 border-white/5" data-testid="effective-policy-panel">
      <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <CardTitle className="text-sm font-mono uppercase tracking-wider flex items-center gap-2">
            <Sliders className="w-4 h-4 text-primary" />
            Effective Policy Configuration
          </CardTitle>
          <CardDescription className="text-xs font-mono">
            Inherited from{" "}
            <span className="text-foreground">{policy.organizationPolicySetName}</span> (
            {policy.organizationSlug}) · {orgCount} organization · {repoCount} repository ·{" "}
            {defaultCount} default
          </CardDescription>
        </div>
        {repoCount > 0 && canEdit && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={isPending}
            onClick={handleResetAll}
            className="font-mono text-xs gap-1.5 shrink-0"
            data-testid="reset-all-repo-overrides-button"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset Overrides
          </Button>
        )}
      </CardHeader>

      <CardContent className="space-y-4 font-mono text-xs">
        {blockedReport.length > 0 && (
          <div
            className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-amber-300 space-y-1"
            data-testid="blocked-override-report"
          >
            <div className="flex items-center gap-2 font-semibold">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              Locked organization settings prevented {blockedReport.length} repository override
              attempt(s):
            </div>
            <ul className="list-disc pl-5 space-y-0.5 text-[11px]">
              {blockedReport.map((attempt, idx) => (
                <li key={`${attempt.key}-${idx}`}>{attempt.message}</li>
              ))}
            </ul>
          </div>
        )}

        <div className="divide-y divide-white/5 rounded-lg border border-white/10 bg-zinc-950/40">
          {settingsList.map((setting) => (
            <div
              key={setting.key}
              className="flex flex-col md:flex-row md:items-center justify-between gap-2 px-3 py-2.5"
              data-testid={`effective-setting-row-${setting.key}`}
            >
              <div className="space-y-0.5 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-foreground">{setting.label}</span>
                  <Badge
                    variant="outline"
                    className={`text-[10px] uppercase tracking-wider ${ORIGIN_BADGE_CLASSES[setting.origin]}`}
                    data-testid={`origin-badge-${setting.key}`}
                  >
                    {setting.origin === "organization" && (
                      <Building2 className="w-2.5 h-2.5 mr-1" />
                    )}
                    {setting.origin === "repository" && <GitFork className="w-2.5 h-2.5 mr-1" />}
                    {setting.origin}
                  </Badge>
                  <Badge
                    variant="outline"
                    className={
                      setting.isLocked
                        ? "border-amber-500/40 text-amber-400 text-[10px]"
                        : "border-white/10 text-zinc-400 text-[10px]"
                    }
                    data-testid={`lock-badge-${setting.key}`}
                  >
                    {setting.isLocked ? (
                      <>
                        <Lock className="w-2.5 h-2.5 mr-1" /> locked
                      </>
                    ) : (
                      <>
                        <Unlock className="w-2.5 h-2.5 mr-1" /> unlocked
                      </>
                    )}
                  </Badge>
                </div>
                <div className="text-[11px] text-zinc-400">
                  Effective:{" "}
                  <span className="text-foreground">{formatSettingValue(setting.value)}</span>
                </div>
              </div>
              <div className="shrink-0">{renderControl(setting)}</div>
            </div>
          ))}
        </div>

        {policy.rules.length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-zinc-300 uppercase tracking-wider">
              <Shield className="w-3.5 h-3.5 text-primary" />
              Effective Policy Rules
            </div>
            <div className="divide-y divide-white/5 rounded-lg border border-white/10 bg-zinc-950/40">
              {policy.rules.map((rule) => (
                <div
                  key={rule.policyTemplateId}
                  className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                  data-testid={`effective-rule-row-${rule.policyTemplateId}`}
                >
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-foreground">{rule.name}</span>
                      <Badge
                        variant="outline"
                        className={`text-[10px] uppercase ${ORIGIN_BADGE_CLASSES[rule.origin]}`}
                        data-testid={`rule-origin-${rule.policyTemplateId}`}
                      >
                        {rule.origin}
                      </Badge>
                      {rule.isLocked && (
                        <Badge
                          variant="outline"
                          className="border-amber-500/40 text-amber-400 text-[10px]"
                        >
                          <Lock className="w-2.5 h-2.5 mr-1" /> locked
                        </Badge>
                      )}
                    </div>
                    <div className="text-[11px] text-zinc-400">
                      {rule.isActive ? "Active" : "Disabled"} · {rule.severity} ·{" "}
                      {rule.enforcementMode}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {!rule.isLocked && rule.origin === "repository" && canEdit && (
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={isPending}
                        onClick={() => applyRuleOverride(rule.policyTemplateId, { reset: true })}
                        className="h-7 px-2 text-[11px]"
                      >
                        Inherit
                      </Button>
                    )}
                    <Switch
                      checked={rule.isActive}
                      disabled={rule.isLocked || !canEdit || isPending}
                      aria-label={`Toggle rule ${rule.name} for repository`}
                      onCheckedChange={(checked) =>
                        applyRuleOverride(rule.policyTemplateId, { isActive: checked })
                      }
                      data-testid={`effective-rule-switch-${rule.policyTemplateId}`}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
