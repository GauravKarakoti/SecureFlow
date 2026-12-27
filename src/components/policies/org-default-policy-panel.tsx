"use client";

import React, { useState, useTransition } from "react";
import { toast } from "sonner";
import { Building2, Lock, Unlock, Save, Shield } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import type { OrganizationPolicySetDto } from "@/lib/actions/org-policy";
import {
  ORG_POLICY_SETTING_KEYS,
  ORG_POLICY_SETTING_METADATA,
  SYSTEM_DEFAULT_POLICY_VALUES,
  type OrgPolicySettingKey,
} from "@/lib/policies/org-inheritance";
import { FRAMEWORK_PRESETS } from "@/lib/policies/presets";

interface OrgDefaultPolicyPanelProps {
  initialPolicySet: OrganizationPolicySetDto;
  canEdit: boolean;
}

const GATE_LEVEL_OPTIONS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"] as const;
const CONFIDENCE_OPTIONS = ["HIGH", "MEDIUM", "LOW"] as const;
const BOOLEAN_SETTING_KEYS: readonly OrgPolicySettingKey[] = [
  "filterBlocking",
  "includeDefaults",
  "skipDrafts",
  "requestChangesOnCritical",
  "commitEmailCheckEnabled",
];

export function OrgDefaultPolicyPanel({ initialPolicySet, canEdit }: OrgDefaultPolicyPanelProps) {
  const [policySet, setPolicySet] = useState<OrganizationPolicySetDto>(initialPolicySet);
  const [isPending, startTransition] = useTransition();

  const isSettingLocked = (key: OrgPolicySettingKey) => policySet.lockedSettings.includes(key);
  const isPolicyLocked = (policyId: string) => policySet.lockedPolicyIds.includes(policyId);

  const toggleSettingLock = (key: OrgPolicySettingKey) => {
    setPolicySet((prev) => {
      const next = prev.lockedSettings.includes(key)
        ? prev.lockedSettings.filter((k) => k !== key)
        : [...prev.lockedSettings, key];
      return { ...prev, lockedSettings: next };
    });
  };

  const togglePolicyLock = (policyId: string) => {
    setPolicySet((prev) => {
      const nextLocked = prev.lockedPolicyIds.includes(policyId)
        ? prev.lockedPolicyIds.filter((id) => id !== policyId)
        : [...prev.lockedPolicyIds, policyId];
      const nextRules = prev.ruleDefaults.map((r) =>
        r.policyTemplateId === policyId ? { ...r, isLocked: nextLocked.includes(policyId) } : r,
      );
      return { ...prev, lockedPolicyIds: nextLocked, ruleDefaults: nextRules };
    });
  };

  const getRuleDefault = (templateId: string) => {
    const existing = policySet.ruleDefaults.find((r) => r.policyTemplateId === templateId);
    const tpl = policySet.templates.find((t) => t.id === templateId);
    return (
      existing ?? {
        policyTemplateId: templateId,
        isActive: tpl?.isDefault ?? true,
        severityOverride: null,
        enforcementMode: tpl?.enforcementMode ?? null,
        isLocked: isPolicyLocked(templateId),
      }
    );
  };

  const updateRuleDefault = (
    templateId: string,
    patch: Partial<OrganizationPolicySetDto["ruleDefaults"][number]>,
  ) => {
    setPolicySet((prev) => {
      const exists = prev.ruleDefaults.some((r) => r.policyTemplateId === templateId);
      const base = getRuleDefault(templateId);
      const updated = { ...base, ...patch };
      return {
        ...prev,
        ruleDefaults: exists
          ? prev.ruleDefaults.map((r) => (r.policyTemplateId === templateId ? updated : r))
          : [...prev.ruleDefaults, updated],
      };
    });
  };

  const togglePreset = (presetId: string) => {
    setPolicySet((prev) => {
      const exists = prev.enabledPresets.includes(presetId);
      const next = exists
        ? prev.enabledPresets.filter((p) => p !== presetId)
        : [...prev.enabledPresets, presetId];
      return { ...prev, enabledPresets: next };
    });
  };

  const handleSave = () => {
    startTransition(async () => {
      try {
        const res = await fetch("/api/policies/organization", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            organizationSlug: policySet.organizationSlug || "default",
            name: policySet.name,
            gateBlockOn: policySet.gateBlockOn,
            gateReviewOn: policySet.gateReviewOn,
            minCommentConfidence: policySet.minCommentConfidence,
            minBlockingConfidence: policySet.minBlockingConfidence,
            filterBlocking: policySet.filterBlocking,
            includeDefaults: policySet.includeDefaults,
            skipDrafts: policySet.skipDrafts,
            requestChangesOnCritical: policySet.requestChangesOnCritical,
            commitEmailCheckEnabled: policySet.commitEmailCheckEnabled,
            enabledPresets: policySet.enabledPresets,
            lockedSettings: policySet.lockedSettings,
            lockedPolicyIds: policySet.lockedPolicyIds,
            ruleDefaults: policySet.ruleDefaults.map((r) => ({
              policyTemplateId: r.policyTemplateId,
              isActive: Boolean(r.isActive),
              severityOverride: (r.severityOverride ?? null) as
                "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | null,
              enforcementMode: (r.enforcementMode ?? null) as "ENFORCE" | "SHADOW" | null,
              isLocked: Boolean(
                r.isLocked || policySet.lockedPolicyIds.includes(r.policyTemplateId),
              ),
            })),
          }),
        });
        const data = await res.json();
        if (res.ok && data.ok) {
          if (data.policySet) {
            setPolicySet(data.policySet);
          }
          toast.success(
            "Organization default policy set updated. Inheriting repositories apply changes immediately.",
          );
        } else {
          toast.error(data.error || "Failed to save organization default policy set.");
        }
      } catch (err) {
        toast.error(
          err instanceof Error ? err.message : "Failed to save organization default policy set.",
        );
      }
    });
  };

  const renderLockHeader = (key: OrgPolicySettingKey) => {
    const meta = ORG_POLICY_SETTING_METADATA[key];
    const locked = isSettingLocked(key);
    return (
      <div className="flex items-center justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <span className="font-semibold text-sm">{meta.label}</span>
            {locked ? (
              <Badge
                variant="outline"
                className="border-amber-500/40 bg-amber-500/10 text-amber-400 text-[10px] gap-1"
                data-testid={`org-lock-badge-${key}`}
              >
                <Lock className="w-3 h-3" /> Locked
              </Badge>
            ) : (
              <Badge
                variant="outline"
                className="border-white/15 text-muted-foreground text-[10px]"
              >
                Overridable
              </Badge>
            )}
          </div>
          <p className="text-xs text-muted-foreground">{meta.description}</p>
        </div>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={!canEdit || isPending}
          onClick={() => toggleSettingLock(key)}
          className="text-xs font-mono gap-1.5 shrink-0"
          data-testid={`org-lock-toggle-${key}`}
        >
          {locked ? <Unlock className="w-3.5 h-3.5" /> : <Lock className="w-3.5 h-3.5" />}
          {locked ? "Unlock" : "Lock"}
        </Button>
      </div>
    );
  };

  return (
    <Card className="glass-card border-primary/20" data-testid="org-default-policy-panel">
      <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <CardTitle className="text-lg flex items-center gap-2">
            <Building2 className="w-5 h-5 text-primary" />
            Organization Default Policy Set
          </CardTitle>
          <CardDescription>
            Repositories under <code>{policySet.organizationSlug}</code> inherit these defaults
            automatically without redeploys. Lock individual settings or rules to block repository
            overrides.
          </CardDescription>
        </div>
        <Button
          type="button"
          onClick={handleSave}
          disabled={!canEdit || isPending}
          className="gap-1.5 font-mono text-xs shrink-0"
          data-testid="save-org-policy-set-button"
        >
          <Save className="w-3.5 h-3.5" />
          {isPending ? "Saving..." : "Save Organization Defaults"}
        </Button>
      </CardHeader>

      <CardContent className="space-y-6">
        {/* Severity Thresholds */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {(["gateBlockOn", "gateReviewOn"] as const).map((key) => {
            const currentVal = policySet[key];
            return (
              <div
                key={key}
                className="rounded-lg border border-white/10 p-4 space-y-3 bg-muted/20"
              >
                {renderLockHeader(key)}
                <div className="flex flex-wrap gap-1.5">
                  <Button
                    type="button"
                    size="sm"
                    disabled={!canEdit || isPending}
                    variant={currentVal === null ? "secondary" : "outline"}
                    className="text-xs font-mono"
                    onClick={() => setPolicySet((p) => ({ ...p, [key]: null }))}
                  >
                    Default ({SYSTEM_DEFAULT_POLICY_VALUES[key]})
                  </Button>
                  {GATE_LEVEL_OPTIONS.map((lvl) => (
                    <Button
                      key={lvl}
                      type="button"
                      size="sm"
                      disabled={!canEdit || isPending}
                      variant={currentVal === lvl ? "default" : "outline"}
                      className="text-xs font-mono"
                      onClick={() => setPolicySet((p) => ({ ...p, [key]: lvl }))}
                      data-testid={`org-setting-${key}-${lvl}`}
                    >
                      {lvl}
                    </Button>
                  ))}
                </div>
              </div>
            );
          })}
        </div>

        {/* Confidence Thresholds */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {(["minCommentConfidence", "minBlockingConfidence"] as const).map((key) => {
            const currentVal = policySet[key];
            return (
              <div
                key={key}
                className="rounded-lg border border-white/10 p-4 space-y-3 bg-muted/20"
              >
                {renderLockHeader(key)}
                <div className="flex flex-wrap gap-1.5">
                  <Button
                    type="button"
                    size="sm"
                    disabled={!canEdit || isPending}
                    variant={currentVal === null ? "secondary" : "outline"}
                    className="text-xs font-mono"
                    onClick={() => setPolicySet((p) => ({ ...p, [key]: null }))}
                  >
                    Default ({SYSTEM_DEFAULT_POLICY_VALUES[key]})
                  </Button>
                  {CONFIDENCE_OPTIONS.map((lvl) => (
                    <Button
                      key={lvl}
                      type="button"
                      size="sm"
                      disabled={!canEdit || isPending}
                      variant={currentVal === lvl ? "default" : "outline"}
                      className="text-xs font-mono"
                      onClick={() => setPolicySet((p) => ({ ...p, [key]: lvl }))}
                    >
                      {lvl}
                    </Button>
                  ))}
                </div>
              </div>
            );
          })}
        </div>

        {/* Boolean Governance Flags */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {BOOLEAN_SETTING_KEYS.map((key) => {
            const rawVal = policySet[key] as boolean | null;
            const effectivePreview =
              rawVal !== null ? rawVal : (SYSTEM_DEFAULT_POLICY_VALUES[key] as boolean);
            return (
              <div
                key={key}
                className="rounded-lg border border-white/10 p-4 space-y-3 bg-muted/20"
              >
                {renderLockHeader(key)}
                <div className="flex items-center justify-between pt-1">
                  <span className="text-xs font-mono text-muted-foreground">
                    {rawVal === null
                      ? `Using System Default (${String(effectivePreview)})`
                      : `Organization Default: ${String(rawVal)}`}
                  </span>
                  <div className="flex items-center gap-2">
                    {rawVal !== null && (
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={!canEdit || isPending}
                        onClick={() => setPolicySet((p) => ({ ...p, [key]: null }))}
                        className="text-[11px] h-7 px-2 font-mono"
                      >
                        Reset
                      </Button>
                    )}
                    <Switch
                      checked={effectivePreview}
                      disabled={!canEdit || isPending}
                      aria-label={`Toggle organization default for ${ORG_POLICY_SETTING_METADATA[key].label}`}
                      onCheckedChange={(checked) => setPolicySet((p) => ({ ...p, [key]: checked }))}
                    />
                  </div>
                </div>
              </div>
            );
          })}
        </div>

        {/* Framework Presets */}
        <div className="rounded-lg border border-white/10 p-4 space-y-3 bg-muted/20">
          {renderLockHeader("enabledPresets")}
          <div className="flex flex-wrap gap-2">
            {FRAMEWORK_PRESETS.map((preset) => {
              const selected = policySet.enabledPresets.includes(preset.id);
              return (
                <Button
                  key={preset.id}
                  type="button"
                  size="sm"
                  disabled={!canEdit || isPending}
                  variant={selected ? "default" : "outline"}
                  className="text-xs font-mono"
                  onClick={() => togglePreset(preset.id)}
                >
                  {preset.name}
                </Button>
              );
            })}
          </div>
        </div>

        {/* Organization Default Policy Rules */}
        {policySet.templates.length > 0 && (
          <div className="rounded-lg border border-white/10 p-4 space-y-3 bg-muted/20">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-primary" />
              <span className="font-semibold text-sm">Organization Default Policy Rules</span>
            </div>
            <div className="space-y-2">
              {policySet.templates.slice(0, 12).map((tpl) => {
                const rule = getRuleDefault(tpl.id);
                const locked = isPolicyLocked(tpl.id);
                return (
                  <div
                    key={tpl.id}
                    className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded border border-white/10 bg-background/50 text-xs"
                  >
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold">{tpl.name}</span>
                        {locked && (
                          <Badge
                            variant="outline"
                            className="border-amber-500/40 text-amber-400 text-[10px]"
                          >
                            Locked
                          </Badge>
                        )}
                      </div>
                      <span className="text-muted-foreground font-mono">
                        Severity: {rule.severityOverride ?? tpl.severity} · Mode:{" "}
                        {rule.enforcementMode ?? tpl.enforcementMode ?? "ENFORCE"}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <Switch
                        checked={rule.isActive}
                        disabled={!canEdit || isPending}
                        aria-label={`Organization active state for ${tpl.name}`}
                        onCheckedChange={(checked) =>
                          updateRuleDefault(tpl.id, { isActive: checked })
                        }
                      />
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={!canEdit || isPending}
                        onClick={() => togglePolicyLock(tpl.id)}
                        className="text-xs font-mono h-7 px-2 gap-1"
                        data-testid={`org-rule-lock-${tpl.id}`}
                      >
                        {locked ? <Unlock className="w-3 h-3" /> : <Lock className="w-3 h-3" />}
                        {locked ? "Unlock" : "Lock"}
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        <p className="text-[11px] font-mono text-muted-foreground">
          Managing {ORG_POLICY_SETTING_KEYS.length} inheritable settings ·{" "}
          {policySet.lockedSettings.length} setting(s) and {policySet.lockedPolicyIds.length} policy
          rule(s) locked.
        </p>
      </CardContent>
    </Card>
  );
}
