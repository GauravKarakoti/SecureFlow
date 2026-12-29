"use client";

import React, { useState, useTransition } from "react";
import { toast } from "sonner";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Shield,
  Lock,
  Unlock,
  Save,
  Sliders,
  CheckCircle2,
  AlertTriangle,
  RotateCcw,
} from "lucide-react";
import { updateInstallationSettings } from "@/lib/actions/installation-settings";
import {
  updateInstallationTokenBudget,
  type AdminTokenBudgetOverview,
} from "@/lib/actions/token-budget";
import type { InstallationSettingsDto } from "@/lib/scanner/installation-settings";
import type {
  BudgetExhaustedAction,
  InstallationTokenBudgetStatus,
} from "@/lib/limits/token-budget";
import { Progress } from "@/components/ui/progress";
import { SecretLivenessSettingsCard } from "@/components/admin/SecretLivenessSettingsCard";
import { InstallationGovernanceCard } from "@/components/admin/InstallationGovernanceCard";

interface InstallationSettingsClientProps {
  initialSettings: InstallationSettingsDto;
  initialBudgetOverview?: AdminTokenBudgetOverview | null;
}

const GATE_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"] as const;
const CONFIDENCE_LEVELS = ["HIGH", "MEDIUM", "LOW"] as const;

export default function InstallationSettingsClient({
  initialSettings,
  initialBudgetOverview,
}: InstallationSettingsClientProps) {
  const [settings, setSettings] = useState<InstallationSettingsDto>(initialSettings);
  const [skipAuthorsInput, setSkipAuthorsInput] = useState<string>(
    (initialSettings.skipAuthors || []).join(", "),
  );
  const [budgetInstallations, setBudgetInstallations] = useState<InstallationTokenBudgetStatus[]>(
    initialBudgetOverview?.installations ?? [],
  );
  const [selectedBudgetInstId, setSelectedBudgetInstId] = useState<string>(
    initialSettings.installationId || "default",
  );
  const activeBudgetStatus = budgetInstallations.find(
    (b) => b.installationId === selectedBudgetInstId,
  ) ?? {
    installationId: selectedBudgetInstId,
    monthKey: initialBudgetOverview?.monthKey ?? new Date().toISOString().slice(0, 7),
    resetsAt: initialBudgetOverview?.resetsAt ?? "",
    budget: initialSettings.monthlyTokenBudget ?? null,
    usedTokens: 0,
    remainingTokens: initialSettings.monthlyTokenBudget ?? null,
    percentUsed: 0,
    warningThresholdReached: false,
    exhausted: false,
    exhaustedAction: initialSettings.budgetExhaustedAction ?? "DETERMINISTIC_ONLY",
    alert80SentThisMonth: false,
    alert100SentThisMonth: false,
  };
  const [budgetLimitInput, setBudgetLimitInput] = useState<string>(
    activeBudgetStatus.budget ? String(activeBudgetStatus.budget) : "",
  );
  const [budgetActionInput, setBudgetActionInput] = useState<BudgetExhaustedAction>(
    activeBudgetStatus.exhaustedAction ?? "DETERMINISTIC_ONLY",
  );
  const [isBudgetPending, startBudgetTransition] = useTransition();
  const [isPending, startTransition] = useTransition();

  const handleSelectBudgetInstallation = (nextId: string) => {
    setSelectedBudgetInstId(nextId);
    const match = budgetInstallations.find((b) => b.installationId === nextId);
    setBudgetLimitInput(match?.budget ? String(match.budget) : "");
    setBudgetActionInput(match?.exhaustedAction ?? "DETERMINISTIC_ONLY");
  };

  const handleSaveTokenBudget = () => {
    startBudgetTransition(async () => {
      try {
        const res = await updateInstallationTokenBudget({
          installationId: selectedBudgetInstId || "default",
          monthlyTokenBudget: budgetLimitInput.trim() === "" ? null : budgetLimitInput.trim(),
          budgetExhaustedAction: budgetActionInput,
        });
        if (res.ok && res.status) {
          toast.success(
            `Updated monthly LLM token budget for installation "${res.status.installationId}".`,
          );
          setBudgetInstallations((prev) => {
            const exists = prev.some((item) => item.installationId === res.status!.installationId);
            if (!exists) return [...prev, res.status!];
            return prev.map((item) =>
              item.installationId === res.status!.installationId ? res.status! : item,
            );
          });
          setBudgetLimitInput(res.status.budget ? String(res.status.budget) : "");
          setBudgetActionInput(res.status.exhaustedAction);
        } else {
          toast.error(res.error || "Failed to save token budget.");
        }
      } catch (err: any) {
        toast.error(err?.message || "Failed to save token budget.");
      }
    });
  };

  const isLocked = (key: string) => (settings.lockedSettings || []).includes(key);

  const toggleLock = (key: string) => {
    const currentLocked = settings.lockedSettings || [];
    const updated = currentLocked.includes(key)
      ? currentLocked.filter((k) => k !== key)
      : [...currentLocked, key];
    setSettings((prev) => ({ ...prev, lockedSettings: updated }));
  };

  const handleSave = () => {
    startTransition(async () => {
      try {
        const authorsList = skipAuthorsInput
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);

        const res = await updateInstallationSettings(settings.installationId || "default", {
          ...settings,
          skipAuthors: authorsList,
        });

        if (res.ok) {
          toast.success("Installation default settings updated and audited successfully.");
          if (res.settings) {
            setSettings(res.settings);
            setSkipAuthorsInput((res.settings.skipAuthors || []).join(", "));
          }
        } else {
          toast.error(res.error || "Failed to update settings.");
        }
      } catch (err: any) {
        toast.error(err?.message || "Failed to update settings.");
      }
    });
  };

  return (
    <div className="space-y-8 max-w-5xl mx-auto">
      <div>
        <span className="text-sm font-medium uppercase tracking-widest text-primary">
          Governance &amp; Baseline Controls
        </span>
        <h1 className="mt-1 font-headline text-3xl font-bold tracking-tight">
          Installation Baseline Settings
        </h1>
        <p className="mt-2 text-muted-foreground text-sm">
          Configure default gate severity, confidence thresholds, and skip rules inherited by all
          repositories in this installation. Lock specific settings to prevent repositories from
          weakening organizational security policies in their <code>.secureflow.json</code>.
        </p>
      </div>

      <div className="grid gap-6">
        {/* Gate Block Threshold */}
        <Card className="glass-card">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <CardTitle className="text-base font-semibold">
                    Gate Blocking Threshold (blockOn)
                  </CardTitle>
                  {isLocked("gateBlockOn") ? (
                    <Badge
                      variant="outline"
                      className="border-red-500/30 text-red-400 bg-red-500/10 gap-1 text-[10px]"
                    >
                      <Lock className="w-3 h-3" /> Locked
                    </Badge>
                  ) : (
                    <Badge
                      variant="outline"
                      className="border-white/20 text-muted-foreground gap-1 text-[10px]"
                    >
                      <Unlock className="w-3 h-3" /> Overridable
                    </Badge>
                  )}
                </div>
                <CardDescription className="text-xs">
                  Minimum finding severity that causes a pull request scan check to BLOCK merge.
                </CardDescription>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="gap-1.5 text-xs font-mono"
                onClick={() => toggleLock("gateBlockOn")}
              >
                {isLocked("gateBlockOn") ? (
                  <Unlock className="w-3.5 h-3.5" />
                ) : (
                  <Lock className="w-3.5 h-3.5" />
                )}
                {isLocked("gateBlockOn") ? "Unlock" : "Lock Baseline"}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="pt-2">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant={!settings.gateBlockOn ? "secondary" : "outline"}
                className="text-xs font-mono"
                onClick={() => setSettings((p) => ({ ...p, gateBlockOn: null }))}
              >
                Built-in Default (CRITICAL)
              </Button>
              {GATE_LEVELS.map((level) => (
                <Button
                  key={level}
                  size="sm"
                  variant={settings.gateBlockOn === level ? "default" : "outline"}
                  className="text-xs font-mono"
                  onClick={() => setSettings((p) => ({ ...p, gateBlockOn: level }))}
                >
                  {level}
                </Button>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* Gate Review Threshold */}
        <Card className="glass-card">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <CardTitle className="text-base font-semibold">
                    Gate Review Threshold (reviewOn)
                  </CardTitle>
                  {isLocked("gateReviewOn") ? (
                    <Badge
                      variant="outline"
                      className="border-red-500/30 text-red-400 bg-red-500/10 gap-1 text-[10px]"
                    >
                      <Lock className="w-3 h-3" /> Locked
                    </Badge>
                  ) : (
                    <Badge
                      variant="outline"
                      className="border-white/20 text-muted-foreground gap-1 text-[10px]"
                    >
                      <Unlock className="w-3 h-3" /> Overridable
                    </Badge>
                  )}
                </div>
                <CardDescription className="text-xs">
                  Minimum finding severity that requests security review on a PR.
                </CardDescription>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="gap-1.5 text-xs font-mono"
                onClick={() => toggleLock("gateReviewOn")}
              >
                {isLocked("gateReviewOn") ? (
                  <Unlock className="w-3.5 h-3.5" />
                ) : (
                  <Lock className="w-3.5 h-3.5" />
                )}
                {isLocked("gateReviewOn") ? "Unlock" : "Lock Baseline"}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="pt-2">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant={!settings.gateReviewOn ? "secondary" : "outline"}
                className="text-xs font-mono"
                onClick={() => setSettings((p) => ({ ...p, gateReviewOn: null }))}
              >
                Built-in Default (MEDIUM)
              </Button>
              {GATE_LEVELS.map((level) => (
                <Button
                  key={level}
                  size="sm"
                  variant={settings.gateReviewOn === level ? "default" : "outline"}
                  className="text-xs font-mono"
                  onClick={() => setSettings((p) => ({ ...p, gateReviewOn: level }))}
                >
                  {level}
                </Button>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* Confidence Threshold */}
        <Card className="glass-card">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <CardTitle className="text-base font-semibold">
                    Minimum Confidence Threshold
                  </CardTitle>
                  {isLocked("minCommentConfidence") ? (
                    <Badge
                      variant="outline"
                      className="border-red-500/30 text-red-400 bg-red-500/10 gap-1 text-[10px]"
                    >
                      <Lock className="w-3 h-3" /> Locked
                    </Badge>
                  ) : (
                    <Badge
                      variant="outline"
                      className="border-white/20 text-muted-foreground gap-1 text-[10px]"
                    >
                      <Unlock className="w-3 h-3" /> Overridable
                    </Badge>
                  )}
                </div>
                <CardDescription className="text-xs">
                  Findings with confidence below this threshold are filtered out of PR comments.
                </CardDescription>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="gap-1.5 text-xs font-mono"
                onClick={() => toggleLock("minCommentConfidence")}
              >
                {isLocked("minCommentConfidence") ? (
                  <Unlock className="w-3.5 h-3.5" />
                ) : (
                  <Lock className="w-3.5 h-3.5" />
                )}
                {isLocked("minCommentConfidence") ? "Unlock" : "Lock Baseline"}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="pt-2 space-y-5">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant={!settings.minCommentConfidence ? "secondary" : "outline"}
                className="text-xs font-mono"
                onClick={() => setSettings((p) => ({ ...p, minCommentConfidence: null }))}
              >
                Built-in Default (MEDIUM)
              </Button>
              {CONFIDENCE_LEVELS.map((level) => (
                <Button
                  key={level}
                  size="sm"
                  variant={settings.minCommentConfidence === level ? "default" : "outline"}
                  className="text-xs font-mono"
                  onClick={() => setSettings((p) => ({ ...p, minCommentConfidence: level }))}
                >
                  {level}
                </Button>
              ))}
            </div>

            {/* Blocking confidence opt-in & threshold (#2656) */}
            <div className="border-t border-white/10 pt-4 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Label
                      htmlFor="filter-blocking-switch"
                      className="text-sm font-medium cursor-pointer"
                    >
                      Ignore low-confidence findings when blocking PRs
                    </Label>
                    {isLocked("filterBlocking") && (
                      <Badge
                        variant="outline"
                        className="border-red-500/30 text-red-400 bg-red-500/10 gap-1 text-[10px]"
                      >
                        <Lock className="w-3 h-3" /> Locked
                      </Badge>
                    )}
                  </div>
                  <p className="text-xs text-muted-foreground">
                    When enabled, findings below the blocking confidence threshold are excluded from
                    BLOCKED / REVIEW REQUIRED decisions.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <Switch
                    id="filter-blocking-switch"
                    aria-label="Ignore low-confidence findings when blocking PRs"
                    checked={Boolean(settings.filterBlocking)}
                    onCheckedChange={(checked) =>
                      setSettings((p) => ({ ...p, filterBlocking: checked }))
                    }
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    className="gap-1.5 text-xs font-mono"
                    onClick={() => toggleLock("filterBlocking")}
                  >
                    {isLocked("filterBlocking") ? (
                      <Unlock className="w-3.5 h-3.5" />
                    ) : (
                      <Lock className="w-3.5 h-3.5" />
                    )}
                    {isLocked("filterBlocking") ? "Unlock" : "Lock Baseline"}
                  </Button>
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-medium text-muted-foreground">
                      Minimum Blocking Confidence Threshold
                    </span>
                    {isLocked("minBlockingConfidence") && (
                      <Badge
                        variant="outline"
                        className="border-red-500/30 text-red-400 bg-red-500/10 gap-1 text-[10px]"
                      >
                        <Lock className="w-3 h-3" /> Locked
                      </Badge>
                    )}
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    className="gap-1.5 text-xs font-mono"
                    onClick={() => toggleLock("minBlockingConfidence")}
                  >
                    {isLocked("minBlockingConfidence") ? (
                      <Unlock className="w-3.5 h-3.5" />
                    ) : (
                      <Lock className="w-3.5 h-3.5" />
                    )}
                    {isLocked("minBlockingConfidence") ? "Unlock" : "Lock Baseline"}
                  </Button>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    variant={!settings.minBlockingConfidence ? "secondary" : "outline"}
                    className="text-xs font-mono"
                    onClick={() => setSettings((p) => ({ ...p, minBlockingConfidence: null }))}
                  >
                    Follow Comment Threshold ({settings.minCommentConfidence ?? "MEDIUM"})
                  </Button>
                  {CONFIDENCE_LEVELS.map((level) => (
                    <Button
                      key={`blocking-${level}`}
                      size="sm"
                      variant={settings.minBlockingConfidence === level ? "default" : "outline"}
                      className="text-xs font-mono"
                      onClick={() => setSettings((p) => ({ ...p, minBlockingConfidence: level }))}
                    >
                      {level}
                    </Button>
                  ))}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Built-in Ignore Defaults */}
        <Card className="glass-card">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <CardTitle className="text-base font-semibold">
                    Default Ignore Patterns (includeDefaults)
                  </CardTitle>
                  {isLocked("includeDefaults") ? (
                    <Badge
                      variant="outline"
                      className="border-red-500/30 text-red-400 bg-red-500/10 gap-1 text-[10px]"
                    >
                      <Lock className="w-3 h-3" /> Locked
                    </Badge>
                  ) : (
                    <Badge
                      variant="outline"
                      className="border-white/20 text-muted-foreground gap-1 text-[10px]"
                    >
                      <Unlock className="w-3 h-3" /> Overridable
                    </Badge>
                  )}
                </div>
                <CardDescription className="text-xs">
                  Automatically ignore compiled binaries, minified bundles, lockfiles, and
                  documentation.
                </CardDescription>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="gap-1.5 text-xs font-mono"
                onClick={() => toggleLock("includeDefaults")}
              >
                {isLocked("includeDefaults") ? (
                  <Unlock className="w-3.5 h-3.5" />
                ) : (
                  <Lock className="w-3.5 h-3.5" />
                )}
                {isLocked("includeDefaults") ? "Unlock" : "Lock Baseline"}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="pt-2 flex items-center justify-between">
            <span className="text-sm font-medium">Enable Default Ignore Patterns</span>
            <Switch
              checked={settings.includeDefaults ?? true}
              onCheckedChange={(checked) =>
                setSettings((p) => ({ ...p, includeDefaults: checked }))
              }
              aria-label="Toggle includeDefaults"
            />
          </CardContent>
        </Card>

        {/* Skip Draft PRs */}
        <Card className="glass-card">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <CardTitle className="text-base font-semibold">
                    Skip Draft Pull Requests (skipDrafts)
                  </CardTitle>
                  {isLocked("skipDrafts") ? (
                    <Badge
                      variant="outline"
                      className="border-red-500/30 text-red-400 bg-red-500/10 gap-1 text-[10px]"
                    >
                      <Lock className="w-3 h-3" /> Locked
                    </Badge>
                  ) : (
                    <Badge
                      variant="outline"
                      className="border-white/20 text-muted-foreground gap-1 text-[10px]"
                    >
                      <Unlock className="w-3 h-3" /> Overridable
                    </Badge>
                  )}
                </div>
                <CardDescription className="text-xs">
                  Automatically skip scanning PRs marked as Draft to save inference budget.
                </CardDescription>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="gap-1.5 text-xs font-mono"
                onClick={() => toggleLock("skipDrafts")}
              >
                {isLocked("skipDrafts") ? (
                  <Unlock className="w-3.5 h-3.5" />
                ) : (
                  <Lock className="w-3.5 h-3.5" />
                )}
                {isLocked("skipDrafts") ? "Unlock" : "Lock Baseline"}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="pt-2 flex items-center justify-between">
            <span className="text-sm font-medium">Skip Draft PR Scans</span>
            <Switch
              checked={settings.skipDrafts ?? false}
              onCheckedChange={(checked) => setSettings((p) => ({ ...p, skipDrafts: checked }))}
              aria-label="Toggle skipDrafts"
            />
          </CardContent>
        </Card>

        {/* Skip Authors */}
        <Card className="glass-card">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <CardTitle className="text-base font-semibold">
                    Skip Authors Baseline (skipAuthors)
                  </CardTitle>
                  {isLocked("skipAuthors") ? (
                    <Badge
                      variant="outline"
                      className="border-red-500/30 text-red-400 bg-red-500/10 gap-1 text-[10px]"
                    >
                      <Lock className="w-3 h-3" /> Locked
                    </Badge>
                  ) : (
                    <Badge
                      variant="outline"
                      className="border-white/20 text-muted-foreground gap-1 text-[10px]"
                    >
                      <Unlock className="w-3 h-3" /> Overridable
                    </Badge>
                  )}
                </div>
                <CardDescription className="text-xs">
                  Comma-separated list of usernames or bot patterns (e.g.{" "}
                  <code>dependabot[bot], *bot*</code>) to bypass.
                </CardDescription>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="gap-1.5 text-xs font-mono"
                onClick={() => toggleLock("skipAuthors")}
              >
                {isLocked("skipAuthors") ? (
                  <Unlock className="w-3.5 h-3.5" />
                ) : (
                  <Lock className="w-3.5 h-3.5" />
                )}
                {isLocked("skipAuthors") ? "Unlock" : "Lock Baseline"}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="pt-2 space-y-2">
            <Input
              value={skipAuthorsInput}
              onChange={(e) => setSkipAuthorsInput(e.target.value)}
              placeholder="e.g. dependabot[bot], renovate[bot], *bot*"
              className="font-mono text-xs"
            />
          </CardContent>
        </Card>

        {/* Monthly LLM Token Budget (#2135) */}
        <Card className="glass-card" data-testid="token-budget-card">
          <CardHeader className="pb-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="space-y-1">
                <CardTitle className="text-base font-semibold">Monthly LLM Token Budget</CardTitle>
                <CardDescription className="text-xs">
                  Cap monthly LLM token consumption per installation, alert admins at 80% and 100%,
                  and automatically switch to deterministic rules or pause scans when exhausted.
                  Counters reset on the 1st of each month (UTC).
                </CardDescription>
              </div>
              {activeBudgetStatus.budget !== null ? (
                <Badge
                  variant="outline"
                  className={
                    activeBudgetStatus.exhausted
                      ? "border-red-500/40 bg-red-500/10 text-red-400 text-[10px]"
                      : activeBudgetStatus.warningThresholdReached
                        ? "border-amber-500/40 bg-amber-500/10 text-amber-300 text-[10px]"
                        : "border-emerald-500/40 bg-emerald-500/10 text-emerald-400 text-[10px]"
                  }
                  data-testid="token-budget-status-badge"
                >
                  {activeBudgetStatus.exhausted
                    ? "Exhausted (100%)"
                    : activeBudgetStatus.warningThresholdReached
                      ? `Warning (${activeBudgetStatus.percentUsed}%)`
                      : `Healthy (${activeBudgetStatus.percentUsed}%)`}
                </Badge>
              ) : (
                <Badge
                  variant="outline"
                  className="border-white/20 text-muted-foreground text-[10px]"
                  data-testid="token-budget-status-badge"
                >
                  Unlimited
                </Badge>
              )}
            </div>
          </CardHeader>
          <CardContent className="space-y-5">
            {budgetInstallations.length > 0 && (
              <div className="flex flex-wrap items-center gap-2">
                {budgetInstallations.map((inst) => (
                  <Button
                    key={inst.installationId}
                    type="button"
                    size="sm"
                    variant={selectedBudgetInstId === inst.installationId ? "default" : "outline"}
                    className="text-xs font-mono"
                    onClick={() => handleSelectBudgetInstallation(inst.installationId)}
                  >
                    {inst.installationId}
                  </Button>
                ))}
              </div>
            )}

            <div className="space-y-2 rounded-lg border border-white/10 bg-white/[0.02] p-4">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-mono text-muted-foreground">
                  {activeBudgetStatus.monthKey} Usage ({selectedBudgetInstId})
                </span>
                <span className="font-mono font-semibold" data-testid="token-budget-usage-text">
                  {activeBudgetStatus.budget !== null
                    ? `${activeBudgetStatus.usedTokens.toLocaleString("en-US")} / ${activeBudgetStatus.budget.toLocaleString("en-US")} tokens (${activeBudgetStatus.percentUsed}%)`
                    : `${activeBudgetStatus.usedTokens.toLocaleString("en-US")} tokens consumed (No limit set)`}
                </span>
              </div>
              <Progress
                value={
                  activeBudgetStatus.budget !== null
                    ? Math.min(activeBudgetStatus.percentUsed, 100)
                    : 0
                }
                aria-label="Monthly LLM token budget consumption"
                data-testid="token-budget-progress"
              />
              {activeBudgetStatus.resetsAt && (
                <p className="text-[11px] font-mono text-muted-foreground">
                  Resets on {activeBudgetStatus.resetsAt.slice(0, 10)} UTC
                </p>
              )}
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="installation-budget-id" className="text-xs font-mono">
                  Installation ID
                </Label>
                <Input
                  id="installation-budget-id"
                  value={selectedBudgetInstId}
                  onChange={(e) => handleSelectBudgetInstallation(e.target.value)}
                  placeholder="default"
                  className="font-mono text-xs"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="monthly-token-budget-input" className="text-xs font-mono">
                  Monthly Token Limit (blank = unlimited)
                </Label>
                <Input
                  id="monthly-token-budget-input"
                  type="number"
                  min={1}
                  step={1000}
                  value={budgetLimitInput}
                  onChange={(e) => setBudgetLimitInput(e.target.value)}
                  placeholder="e.g. 500000"
                  className="font-mono text-xs"
                />
              </div>
            </div>

            <div className="space-y-2">
              <Label className="text-xs font-mono">When Monthly Budget Is Exhausted</Label>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant={budgetActionInput === "DETERMINISTIC_ONLY" ? "default" : "outline"}
                  className="text-xs font-mono"
                  onClick={() => setBudgetActionInput("DETERMINISTIC_ONLY")}
                >
                  Deterministic Rules Only (with PR notice)
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant={budgetActionInput === "PAUSE_SCANS" ? "default" : "outline"}
                  className="text-xs font-mono"
                  onClick={() => setBudgetActionInput("PAUSE_SCANS")}
                >
                  Pause Scans Until Reset
                </Button>
              </div>
            </div>

            <div className="flex justify-end">
              <Button
                type="button"
                size="sm"
                onClick={handleSaveTokenBudget}
                disabled={isBudgetPending}
                className="gap-1.5"
                data-testid="save-token-budget-btn"
              >
                <Save className="w-3.5 h-3.5" />
                {isBudgetPending ? "Saving Budget..." : "Save Token Budget"}
              </Button>
            </div>
          </CardContent>
        </Card>

        <SecretLivenessSettingsCard
          installationId={selectedBudgetInstId || initialSettings.installationId || "default"}
          initialEnabled={Boolean(initialSettings.secretLivenessVerificationEnabled)}
          initialAcknowledgedAt={initialSettings.secretLivenessAcknowledgedAt ?? null}
          initialAcknowledgedText={initialSettings.secretLivenessAcknowledgedText ?? null}
        />
        <InstallationGovernanceCard
          defaultInstallationId={
            selectedBudgetInstId || initialSettings.installationId || "default"
          }
        />
      </div>

      <div className="flex items-center justify-end gap-3 pt-4 border-t border-border">
        <Button onClick={handleSave} disabled={isPending} className="gap-2">
          <Save className="w-4 h-4" />
          {isPending ? "Saving..." : "Save Baseline Settings"}
        </Button>
      </div>
    </div>
  );
}
