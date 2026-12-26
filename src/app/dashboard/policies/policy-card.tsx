"use client";

import { useState, useOptimistic, useTransition } from "react";
import { useSession } from "next-auth/react";
import { can } from "@/lib/auth/permissions";
import { Card, CardContent, CardHeader, CardTitle, CardFooter } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Lock,
  AlertOctagon,
  AlertTriangle,
  AlertCircle,
  Info,
  ShieldCheck,
  ShieldAlert,
  Eye,
  FileKey2,
  ScanLine,
  History,
  Edit3,
  Trash2,
  ExternalLink,
  CheckCircle2,
  PauseCircle,
  Loader2,
} from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { useToast } from "@/hooks/use-toast";
import { resolvePolicyGuidance } from "@/lib/policies/built-in";
import { CweBadge } from "@/components/ui/cwe-badge";
import { OwaspBadge } from "@/components/ui/owasp-badge";
import { PolicyHistoryModal } from "./policy-history-modal";
import { PolicyEditModal } from "./policy-edit-modal";
import { useTranslations } from "@/components/i18n-provider";

export function PolicyCard({
  id,
  title,
  description,
  isActive,
  severity,
  defaultSeverity,
  severityOverride,
  action,
  enforcementMode = "ENFORCE",
  rules,
  helpUrl,
  guidance,
  canToggle: canToggleProp,
  canEdit: canEditProp,
  isBuiltIn = true,
  toggleAction,
  deleteAction,
  overrideSeverityAction,
  resetSeverityAction,
  setEnforcementModeAction,
}: any) {
  const baseDefaultSeverity = defaultSeverity || severity;
  const [effectiveSeverity, setEffectiveSeverity] = useState<string>(severity);
  const [isSeverityUpdating, setIsSeverityUpdating] = useState(false);
  const [currentMode, setCurrentMode] = useState<"ENFORCE" | "SHADOW">(
    String(enforcementMode).toUpperCase() === "SHADOW" ? "SHADOW" : "ENFORCE",
  );
  const [isModeUpdating, setIsModeUpdating] = useState(false);
  const isSeverityOverridden = Boolean(
    baseDefaultSeverity &&
    effectiveSeverity !== baseDefaultSeverity &&
    (severityOverride || defaultSeverity),
  );
  const policyGuidance = resolvePolicyGuidance({ name: title, helpUrl, guidance });
  const effectiveHelpUrl = helpUrl || policyGuidance.helpUrl;
  const effectiveGuidance = guidance || policyGuidance.guidance;
  // Initialize optimistic state using the real state from the database
  const [optimisticActive, addOptimisticActive] = useOptimistic(
    isActive,
    (currentState: boolean, optimisticValue: boolean) => optimisticValue,
  );
  const [isPending, startTransition] = useTransition();
  const { data: session } = useSession();
  const canToggle =
    canToggleProp !== undefined
      ? Boolean(canToggleProp)
      : session?.user
        ? can(session.user, null, "policies:toggle")
        : true;
  const canEdit =
    canEditProp !== undefined
      ? Boolean(canEditProp)
      : session?.user
        ? can(session.user, null, "policies:edit")
        : true;
  const { toast } = useToast();
  const t = useTranslations("policies");
  const [isHistoryOpen, setIsHistoryOpen] = useState(false);
  const [isEditOpen, setIsEditOpen] = useState(false);
  const [isDeleteOpen, setIsDeleteOpen] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);

  /**
   * Send the state the user asked for.
   *
   * `checked` is what the switch is being moved to. It used to be used for the
   * optimistic update and then discarded: the request carried `currentState`
   * — the `isActive` prop, which does not change until the server component
   * re-renders — and the action wrote `!currentState`. Two clicks before that
   * re-render sent the same previous state and wrote the same value twice, so
   * the switch showed off, the database said on, and the revalidation snapped
   * it back with no explanation (#660).
   *
   * The optimistic update is inside the transition so React reverts it on its
   * own when the action settles; the toast is what tells the user why.
   */
  const handleToggle = (checked: boolean) => {
    if (!canToggle) return;
    startTransition(async () => {
      addOptimisticActive(checked);

      const result = await toggleAction({ templateId: id, isActive: checked });

      if (!result?.ok) {
        toast({
          variant: "destructive",
          title: "Rule not updated",
          description: result?.error ?? "The rule could not be updated. Please try again.",
        });
      }
    });
  };

  const handleConfirmDelete = async () => {
    if (!deleteAction || !canEdit || isBuiltIn) return;
    setIsDeleting(true);
    try {
      const result = await deleteAction({ templateId: id });
      if (!result?.ok) {
        toast({
          variant: "destructive",
          title: "Delete failed",
          description: result?.error ?? "The policy could not be deleted.",
        });
        return;
      }
      toast({
        title: "Policy deleted",
        description: `Deleted "${title}".`,
      });
      setIsDeleteOpen(false);
    } catch (err: any) {
      toast({
        variant: "destructive",
        title: "Delete failed",
        description: err?.message ?? "The policy could not be deleted.",
      });
    } finally {
      setIsDeleting(false);
    }
  };

  const handleSeverityChange = async (nextSeverity: string) => {
    if (!canEdit || typeof overrideSeverityAction !== "function") return;
    const prev = effectiveSeverity;
    setEffectiveSeverity(nextSeverity);
    setIsSeverityUpdating(true);
    try {
      const result = await overrideSeverityAction({
        templateId: id,
        severity: nextSeverity,
      });
      if (!result?.ok) {
        setEffectiveSeverity(prev);
        toast({
          variant: "destructive",
          title: "Severity update failed",
          description: result?.error ?? "Could not update policy severity.",
        });
      } else {
        setEffectiveSeverity(result.effectiveSeverity ?? nextSeverity);
      }
    } catch (err: any) {
      setEffectiveSeverity(prev);
      toast({
        variant: "destructive",
        title: "Severity update failed",
        description: err?.message ?? "Could not update policy severity.",
      });
    } finally {
      setIsSeverityUpdating(false);
    }
  };

  const handleResetSeverity = async () => {
    if (!canEdit || typeof resetSeverityAction !== "function") return;
    const prev = effectiveSeverity;
    setEffectiveSeverity(baseDefaultSeverity);
    setIsSeverityUpdating(true);
    try {
      const result = await resetSeverityAction({ templateId: id });
      if (!result?.ok) {
        setEffectiveSeverity(prev);
        toast({
          variant: "destructive",
          title: "Reset failed",
          description: result?.error ?? "Could not restore default policy severity.",
        });
      } else {
        setEffectiveSeverity(result.effectiveSeverity ?? baseDefaultSeverity);
      }
    } catch (err: any) {
      setEffectiveSeverity(prev);
      toast({
        variant: "destructive",
        title: "Reset failed",
        description: err?.message ?? "Could not restore default policy severity.",
      });
    } finally {
      setIsSeverityUpdating(false);
    }
  };

  const handleEnforcementModeChange = async (nextMode: "ENFORCE" | "SHADOW") => {
    if (!canToggle || typeof setEnforcementModeAction !== "function") return;
    const prev = currentMode;
    setCurrentMode(nextMode);
    setIsModeUpdating(true);
    try {
      const result = await setEnforcementModeAction({
        templateId: id,
        enforcementMode: nextMode,
      });
      if (!result?.ok) {
        setCurrentMode(prev);
        toast({
          variant: "destructive",
          title: "Enforcement mode update failed",
          description: result?.error ?? "Could not update policy enforcement mode.",
        });
      } else {
        const savedMode =
          String(result.enforcementMode ?? nextMode).toUpperCase() === "SHADOW"
            ? "SHADOW"
            : "ENFORCE";
        setCurrentMode(savedMode);
        toast({
          title: savedMode === "ENFORCE" ? "Policy switched to Enforce" : "Policy set to Shadow",
          description: `"${title}" is now in ${savedMode === "ENFORCE" ? "Enforce" : "Shadow"} mode.`,
        });
      }
    } catch (err: any) {
      setCurrentMode(prev);
      toast({
        variant: "destructive",
        title: "Enforcement mode update failed",
        description: err?.message ?? "Could not update policy enforcement mode.",
      });
    } finally {
      setIsModeUpdating(false);
    }
  };

  return (
    <Card
      className={`glass-card group relative overflow-hidden flex flex-col rounded-sm transition-all duration-300 ${optimisticActive ? "border-primary/40 shadow-[0_0_24px_hsl(var(--primary)/0.12)]" : "border-border bg-card/80"}`}
    >
      <div
        className="forced-colors-decorative absolute inset-x-0 top-0 h-1 bg-primary/80"
        aria-hidden="true"
      />
      <div
        className="forced-colors-decorative absolute inset-0 opacity-[0.06] [background-image:linear-gradient(hsl(var(--foreground)/0.45)_1px,transparent_1px),linear-gradient(90deg,hsl(var(--foreground)/0.45)_1px,transparent_1px)] [background-size:18px_18px] pointer-events-none"
        aria-hidden="true"
      />
      <div
        className="forced-colors-decorative absolute -end-12 -top-12 h-28 w-28 rotate-45 rtl:-rotate-45 border border-primary/20 bg-primary/5"
        aria-hidden="true"
      />
      <div className="absolute top-3 end-3 z-10 min-h-[44px] min-w-[44px] flex items-center justify-center">
        <Switch
          checked={optimisticActive}
          disabled={isPending || !canToggle}
          onCheckedChange={handleToggle}
          aria-label={`${optimisticActive ? "Disable" : "Enable"} rule: ${title}`}
          className="focus-visible:ring-2 focus-visible:ring-primary"
        />
      </div>

      <CardHeader className="relative z-[1] pt-7 pb-4">
        <div className="flex items-center justify-between gap-3 mb-5 pe-12 text-[9px] font-mono uppercase tracking-[0.24em] text-muted-foreground">
          <span className="flex items-center gap-1.5">
            <FileKey2 className="w-3 h-3 text-primary" aria-hidden="true" /> The Rules
          </span>
          <span className="flex items-center gap-1">
            <ScanLine className="w-3 h-3" aria-hidden="true" /> Active file
          </span>
        </div>

        <div className="flex items-start flex-wrap gap-2 mb-3">
          <div
            className={`p-2.5 rounded-sm border ${optimisticActive ? "bg-primary/10 border-primary/30 text-primary" : "bg-muted border-border text-muted-foreground"}`}
          >
            <Lock className="w-4 h-4" aria-hidden="true" />
          </div>
          <Badge
            variant="outline"
            role="status"
            className={`mt-0.5 text-[10px] tracking-widest rounded-sm gap-1 ${optimisticActive ? "border-emerald-600/50 text-emerald-700 dark:text-emerald-400" : "border-border text-muted-foreground"}`}
          >
            {optimisticActive ? (
              <CheckCircle2 className="w-3 h-3 shrink-0" aria-hidden="true" />
            ) : (
              <PauseCircle className="w-3 h-3 shrink-0" aria-hidden="true" />
            )}
            <span>{optimisticActive ? "Active" : "Inactive"}</span>
          </Badge>
          <Badge
            variant="outline"
            className={`mt-0.5 text-[10px] tracking-widest rounded-sm gap-1 ${optimisticActive ? "border-primary/50 text-primary" : ""}`}
          >
            {action === "BLOCK" || action === "DENY" ? (
              <ShieldAlert className="w-3 h-3 shrink-0" aria-hidden="true" />
            ) : action === "REVIEW REQUIRED" ? (
              <Eye className="w-3 h-3 shrink-0" aria-hidden="true" />
            ) : (
              <Info className="w-3 h-3 shrink-0" aria-hidden="true" />
            )}
            <span>{action}</span>
          </Badge>
          <Badge
            variant="outline"
            data-testid={`policy-mode-badge-${id}`}
            className={`mt-0.5 text-[10px] tracking-widest rounded-sm gap-1 ${
              currentMode === "SHADOW"
                ? "border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300"
                : "border-emerald-500/40 text-emerald-700 dark:text-emerald-300"
            }`}
          >
            <span>{currentMode === "SHADOW" ? "Shadow" : "Enforce"}</span>
          </Badge>
          <CweBadge cwe={policyGuidance.cwe} className="mt-0.5" />
          <OwaspBadge owasp={policyGuidance.owasp} className="mt-0.5" />
        </div>

        <TooltipProvider delayDuration={150}>
          <Tooltip>
            <TooltipTrigger asChild>
              <CardTitle className="text-lg leading-tight pe-12 cursor-help select-none">
                {title}
              </CardTitle>
            </TooltipTrigger>
            <TooltipContent
              side="bottom"
              align="center"
              sideOffset={6}
              collisionPadding={12}
              className="w-[calc(100vw-2rem)] max-w-[var(--radix-tooltip-trigger-width)] bg-neutral-950 dark:bg-zinc-950 text-neutral-100 dark:text-zinc-100 border border-neutral-800 dark:border-zinc-800 shadow-2xl z-50 p-3 rounded-md opacity-100 backdrop-blur-none"
            >
              <p className="text-xs leading-relaxed font-normal">{description}</p>
            </TooltipContent>
          </Tooltip>
        </TooltipProvider>
      </CardHeader>

      <CardContent className="relative z-[1] space-y-4 flex-1 pt-0">
        <div className="mb-3 border-s-2 border-primary/50 ps-3 text-[10px] uppercase tracking-[0.18em] text-muted-foreground">
          {t("ruleConditions")}
        </div>
        <div className="space-y-2">
          {rules.length > 0 ? (
            rules.slice(0, 3).map((rule: string, i: number) => (
              <div
                key={i}
                className="flex items-start gap-3 text-xs text-muted-foreground p-2.5 bg-background/40 border border-foreground/10 rounded-sm"
              >
                <ShieldCheck
                  className={`w-3.5 h-3.5 shrink-0 mt-0.5 ${optimisticActive ? "text-primary" : "text-muted-foreground"}`}
                />
                <span className="font-mono text-[10px] truncate">{rule}</span>
              </div>
            ))
          ) : (
            <div className="text-xs text-muted-foreground italic p-2">{t("standardRuleSet")}</div>
          )}
          {rules.length > 3 && (
            <div className="text-[10px] text-muted-foreground ps-2 italic">
              + {rules.length - 3} more rule{rules.length - 3 > 1 ? "s" : ""}
            </div>
          )}
        </div>

        {effectiveHelpUrl && (
          <div className="pt-2 border-t border-foreground/5 space-y-1">
            <a
              href={effectiveHelpUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 text-xs text-primary hover:underline font-medium"
              data-testid={`policy-how-to-fix-${id}`}
            >
              <span>{t("howToFix")}</span>
              <ExternalLink className="w-3 h-3" />
            </a>
            {effectiveGuidance && (
              <p className="text-[11px] text-muted-foreground leading-normal">
                {effectiveGuidance}
              </p>
            )}
          </div>
        )}
      </CardContent>

      <CardFooter className="relative z-[1] pt-3 pb-3 flex flex-wrap items-center justify-between gap-2 border-t border-foreground/10 text-[10px] font-bold uppercase tracking-wider text-muted-foreground mt-auto bg-background/30">
        <div className="flex items-center flex-wrap gap-1.5">
          {effectiveSeverity === "CRITICAL" ? (
            <AlertOctagon
              className={`w-3.5 h-3.5 ${optimisticActive ? "text-red-700 dark:text-red-400" : ""}`}
              aria-hidden="true"
            />
          ) : effectiveSeverity === "HIGH" ? (
            <AlertTriangle
              className={`w-3.5 h-3.5 ${optimisticActive ? "text-orange-700 dark:text-orange-400" : ""}`}
              aria-hidden="true"
            />
          ) : effectiveSeverity === "MEDIUM" ? (
            <AlertCircle className="w-3.5 h-3.5" aria-hidden="true" />
          ) : (
            <Info className="w-3.5 h-3.5" aria-hidden="true" />
          )}
          <span data-testid={`policy-severity-label-${id}`}>{effectiveSeverity}</span>
          {canEdit && typeof overrideSeverityAction === "function" && (
            <select
              aria-label={`Override severity for ${title}`}
              data-testid={`policy-severity-select-${id}`}
              value={effectiveSeverity}
              disabled={isSeverityUpdating}
              onChange={(e) => void handleSeverityChange(e.target.value)}
              className="ms-1 rounded border border-border bg-background px-1.5 py-0.5 text-[10px] font-mono uppercase text-foreground"
            >
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
              <option value="INFO">INFO</option>
            </select>
          )}
          {isSeverityOverridden && (
            <Badge
              variant="outline"
              data-testid={`policy-severity-overridden-${id}`}
              className="text-[9px] px-1.5 py-0 border-amber-500/40 text-amber-700 dark:text-amber-300"
              title={`Default severity: ${baseDefaultSeverity}`}
            >
              Overridden (default {baseDefaultSeverity})
            </Badge>
          )}
          {isSeverityOverridden && canEdit && typeof resetSeverityAction === "function" && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={isSeverityUpdating}
              onClick={() => void handleResetSeverity()}
              data-testid={`reset-policy-severity-${id}`}
              className="h-6 px-2 text-[10px] font-mono uppercase text-primary hover:bg-primary/10"
            >
              Reset
            </Button>
          )}
          {canToggle && typeof setEnforcementModeAction === "function" && (
            <>
              <select
                aria-label={`Enforcement mode for ${title}`}
                data-testid={`policy-mode-select-${id}`}
                value={currentMode}
                disabled={isModeUpdating}
                onChange={(e) =>
                  void handleEnforcementModeChange(
                    e.target.value === "SHADOW" ? "SHADOW" : "ENFORCE",
                  )
                }
                className="ms-1 rounded border border-border bg-background px-1.5 py-0.5 text-[10px] font-mono uppercase text-foreground"
              >
                <option value="ENFORCE">ENFORCE</option>
                <option value="SHADOW">SHADOW</option>
              </select>
              {currentMode === "SHADOW" && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={isModeUpdating}
                  onClick={() => void handleEnforcementModeChange("ENFORCE")}
                  data-testid={`switch-to-enforce-${id}`}
                  className="h-6 px-2 text-[10px] font-mono uppercase border-emerald-500/40 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/10"
                >
                  Switch to Enforce
                </Button>
              )}
            </>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          <Button
            variant="ghost"
            size="sm"
            className="h-10 min-h-[44px] min-w-[44px] px-3 text-[11px] uppercase font-mono tracking-wider hover:bg-primary/10 hover:text-primary"
            onClick={() => {
              if (!canEdit) return;
              setIsEditOpen(true);
            }}
            disabled={!canEdit}
            aria-label={`Edit ${title}`}
            data-testid={`edit-policy-${id}`}
          >
            <Edit3 className="w-3.5 h-3.5 me-1" />
            {t("edit")}
          </Button>
          <Button
            variant="ghost"
            size="sm"
            className="h-10 min-h-[44px] min-w-[44px] px-3 text-[11px] uppercase font-mono tracking-wider hover:bg-primary/10 hover:text-primary"
            onClick={() => setIsHistoryOpen(true)}
            aria-label={`History for ${title}`}
            data-testid={`history-policy-${id}`}
          >
            <History className="w-3.5 h-3.5 me-1" />
            {t("history")}
          </Button>
          {!isBuiltIn && canEdit && typeof deleteAction === "function" && (
            <Button
              variant="ghost"
              size="sm"
              className="h-10 min-h-[44px] min-w-[44px] px-3 text-[11px] uppercase font-mono tracking-wider text-red-400 hover:bg-red-500/10 hover:text-red-300"
              onClick={() => setIsDeleteOpen(true)}
              aria-label={`Delete ${title}`}
              data-testid={`delete-policy-${id}`}
            >
              <Trash2 className="w-3.5 h-3.5 me-1" />
              Delete
            </Button>
          )}
        </div>
      </CardFooter>

      <Dialog open={isDeleteOpen} onOpenChange={setIsDeleteOpen}>
        <DialogContent
          data-testid={`confirm-delete-dialog-${id}`}
          className="w-[calc(100vw-2rem)] max-w-md bg-zinc-950 border border-white/10 text-white"
        >
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-lg text-red-400">
              <Trash2 className="w-5 h-5" />
              Delete Policy
            </DialogTitle>
            <DialogDescription className="text-zinc-400">
              Are you sure you want to delete <strong className="text-white">{title}</strong>? This
              action cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2 pt-2">
            <Button
              type="button"
              variant="outline"
              onClick={() => setIsDeleteOpen(false)}
              disabled={isDeleting}
              className="border-white/10 hover:bg-white/5"
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              onClick={handleConfirmDelete}
              disabled={isDeleting}
              data-testid={`confirm-delete-policy-${id}`}
              className="gap-2"
            >
              {isDeleting && <Loader2 className="w-4 h-4 animate-spin" />}
              Confirm Delete
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <PolicyEditModal
        policyId={id}
        policyName={title}
        currentDescription={description}
        currentSeverity={effectiveSeverity}
        currentHelpUrl={effectiveHelpUrl}
        currentGuidance={effectiveGuidance}
        isOpen={isEditOpen}
        onClose={() => setIsEditOpen(false)}
      />

      <PolicyHistoryModal
        policyId={id}
        policyName={title}
        currentDescription={description}
        currentSeverity={effectiveSeverity}
        currentAction={action}
        currentHelpUrl={effectiveHelpUrl}
        currentGuidance={effectiveGuidance}
        isOpen={isHistoryOpen}
        onClose={() => setIsHistoryOpen(false)}
      />
    </Card>
  );
}
