"use client";

import React, { useState, useTransition } from "react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { ShieldCheck, Users, Save, Lock } from "lucide-react";
import {
  APPROVAL_SEVERITY_OPTIONS,
  APPROVER_ROLE_OPTIONS,
  DEFAULT_DISMISSAL_APPROVAL_POLICY,
  type ApprovalSeverity,
  type ApproverCandidateDto,
  type ApproverRole,
  type DismissalApprovalPolicyDto,
} from "@/lib/triage/approval-workflow";

interface DismissalApprovalPolicyCardProps {
  initialPolicy?: DismissalApprovalPolicyDto | null;
  initialCandidates?: ApproverCandidateDto[];
  canEdit?: boolean;
}

export default function DismissalApprovalPolicyCard({
  initialPolicy = null,
  initialCandidates = [],
  canEdit = true,
}: DismissalApprovalPolicyCardProps) {
  const base = initialPolicy ?? DEFAULT_DISMISSAL_APPROVAL_POLICY;
  const [enabled, setEnabled] = useState<boolean>(base.enabled);
  const [requiredSeverities, setRequiredSeverities] = useState<ApprovalSeverity[]>(
    base.requiredSeverities,
  );
  const [approverRoles, setApproverRoles] = useState<ApproverRole[]>(base.approverRoles);
  const [approverUserIds, setApproverUserIds] = useState<string[]>(base.approverUserIds);
  const [isPending, startTransition] = useTransition();

  const toggleSeverity = (sev: ApprovalSeverity, checked: boolean) => {
    setRequiredSeverities((prev) =>
      checked ? (prev.includes(sev) ? prev : [...prev, sev]) : prev.filter((s) => s !== sev),
    );
  };

  const toggleRole = (role: ApproverRole, checked: boolean) => {
    setApproverRoles((prev) =>
      checked ? (prev.includes(role) ? prev : [...prev, role]) : prev.filter((r) => r !== role),
    );
  };

  const toggleUser = (userId: string, checked: boolean) => {
    setApproverUserIds((prev) =>
      checked
        ? prev.includes(userId)
          ? prev
          : [...prev, userId]
        : prev.filter((id) => id !== userId),
    );
  };

  const handleSave = () => {
    startTransition(async () => {
      try {
        const res = await fetch("/api/settings/dismissal-policy", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            enabled,
            requiredSeverities,
            approverRoles,
            approverUserIds,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          toast.error(data.error || "Failed to update dismissal approval policy.");
          return;
        }
        if (data.policy) {
          setEnabled(Boolean(data.policy.enabled));
          setRequiredSeverities(data.policy.requiredSeverities ?? requiredSeverities);
          setApproverRoles(data.policy.approverRoles ?? approverRoles);
          setApproverUserIds(data.policy.approverUserIds ?? approverUserIds);
        }
        toast.success("Dismissal approval policy saved and recorded in audit log.");
      } catch (err) {
        toast.error(
          err instanceof Error ? err.message : "Failed to update dismissal approval policy.",
        );
      }
    });
  };

  return (
    <Card className="glass-card" data-testid="dismissal-approval-policy-card">
      <CardHeader>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-lg">
              <ShieldCheck className="w-5 h-5 text-primary" aria-hidden="true" />
              Dismissal Approval Policy
              <Badge
                variant="outline"
                data-testid="dismissal-policy-status-badge"
                className={
                  enabled
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400 font-mono text-[10px]"
                    : "border-zinc-500/30 bg-zinc-500/10 text-zinc-400 font-mono text-[10px]"
                }
              >
                {enabled ? "Enabled" : "Off by default"}
              </Badge>
            </CardTitle>
            <CardDescription className="mt-1">
              Require secondary approval before dismissals of selected severities unblock the PR
              gate. Requesters can never approve their own request.
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Switch
              checked={enabled}
              onCheckedChange={setEnabled}
              disabled={!canEdit || isPending}
              aria-label="Enable dismissal approval policy"
              data-testid="dismissal-approval-enabled-toggle"
            />
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-6">
        {!canEdit && (
          <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
            <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Only administrators can modify dismissal approval policy settings.</span>
          </div>
        )}

        <div className="space-y-2.5">
          <p className="text-xs font-mono uppercase tracking-wider text-muted-foreground">
            Severities Requiring Approval
          </p>
          <div className="flex flex-wrap gap-3">
            {APPROVAL_SEVERITY_OPTIONS.map((sev) => {
              const checked = requiredSeverities.includes(sev);
              return (
                <label
                  key={sev}
                  className="inline-flex items-center gap-2 rounded-lg border border-foreground/10 bg-foreground/[0.02] px-3 py-1.5 text-xs font-mono cursor-pointer"
                >
                  <Checkbox
                    checked={checked}
                    disabled={!canEdit || isPending}
                    onCheckedChange={(val) => toggleSeverity(sev, Boolean(val))}
                    data-testid={`dismissal-policy-severity-${sev}`}
                    aria-label={`Require approval for ${sev} severity`}
                  />
                  <span>{sev}</span>
                </label>
              );
            })}
          </div>
        </div>

        <div className="space-y-2.5">
          <p className="text-xs font-mono uppercase tracking-wider text-muted-foreground">
            Designated Approver Roles
          </p>
          <div className="flex flex-wrap gap-3">
            {APPROVER_ROLE_OPTIONS.map((role) => {
              const checked = approverRoles.includes(role);
              return (
                <label
                  key={role}
                  className="inline-flex items-center gap-2 rounded-lg border border-foreground/10 bg-foreground/[0.02] px-3 py-1.5 text-xs font-mono cursor-pointer"
                >
                  <Checkbox
                    checked={checked}
                    disabled={!canEdit || isPending}
                    onCheckedChange={(val) => toggleRole(role, Boolean(val))}
                    data-testid={`dismissal-policy-role-${role}`}
                    aria-label={`Allow ${role} role to approve dismissals`}
                  />
                  <span>{role}</span>
                </label>
              );
            })}
          </div>
        </div>

        {initialCandidates.length > 0 && (
          <div className="space-y-2.5">
            <p className="text-xs font-mono uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
              <Users className="w-3.5 h-3.5" aria-hidden="true" />
              Specific Designated Approvers (Optional)
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {initialCandidates.map((candidate) => {
                const checked = approverUserIds.includes(candidate.id);
                const label =
                  candidate.name || candidate.codename || candidate.email || candidate.id;
                return (
                  <label
                    key={candidate.id}
                    className="flex items-center justify-between gap-2 rounded-lg border border-foreground/10 bg-foreground/[0.02] px-3 py-2 text-xs cursor-pointer"
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <Checkbox
                        checked={checked}
                        disabled={!canEdit || isPending}
                        onCheckedChange={(val) => toggleUser(candidate.id, Boolean(val))}
                        data-testid={`dismissal-policy-user-${candidate.id}`}
                        aria-label={`Designate ${label} as approver`}
                      />
                      <span className="truncate font-medium">{label}</span>
                    </span>
                    <Badge variant="outline" className="text-[10px] font-mono shrink-0">
                      {candidate.role}
                    </Badge>
                  </label>
                );
              })}
            </div>
          </div>
        )}

        <div className="flex justify-end">
          <Button
            type="button"
            onClick={handleSave}
            disabled={!canEdit || isPending}
            data-testid="dismissal-policy-save-button"
            className="gap-2"
          >
            <Save className="w-4 h-4" aria-hidden="true" />
            {isPending ? "Saving..." : "Save Dismissal Policy"}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
