"use client";

import { useState, useEffect, useCallback } from "react";
import { History, RotateCcw, ArrowLeftRight, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  computePolicyMetadataChanges,
  computeTextDiff,
  type PolicyVersionDto,
} from "@/lib/policies/versioning";
import { getPolicyVersions, rollbackPolicy } from "./actions";
import { useToast } from "@/hooks/use-toast";
import { TimeAgo } from "@/components/time-ago";

const CURRENT_LIVE_TARGET = "CURRENT_LIVE";

interface PolicyHistoryModalProps {
  policyId: string;
  policyName: string;
  currentDescription: string;
  currentSeverity: string;
  currentAction?: string;
  currentHelpUrl?: string | null;
  currentGuidance?: string | null;
  isOpen: boolean;
  onClose: () => void;
}

function formatAuthor(editor?: PolicyVersionDto["editor"] | null): string {
  return editor?.name || editor?.codename || editor?.email || "User";
}

export function PolicyHistoryModal({
  policyId,
  policyName,
  currentDescription,
  currentSeverity,
  currentAction,
  currentHelpUrl,
  currentGuidance,
  isOpen,
  onClose,
}: PolicyHistoryModalProps) {
  const { toast } = useToast();
  const [versions, setVersions] = useState<PolicyVersionDto[]>([]);
  const [isLoading, setIsLoading] = useState(false);
  const [baseVersionId, setBaseVersionId] = useState<string | null>(null);
  const [targetVersionId, setTargetVersionId] = useState<string>(CURRENT_LIVE_TARGET);
  const [isRollingBack, setIsRollingBack] = useState(false);

  const fetchVersions = useCallback(async () => {
    setIsLoading(true);
    try {
      const data = await getPolicyVersions(policyId);
      setVersions(data);
      if (data.length >= 2) {
        // Default to comparing the previous version against the latest recorded version
        setBaseVersionId(data[1]!.id);
        setTargetVersionId(data[0]!.id);
      } else if (data.length === 1) {
        setBaseVersionId(data[0]!.id);
        setTargetVersionId(CURRENT_LIVE_TARGET);
      } else {
        setBaseVersionId(null);
        setTargetVersionId(CURRENT_LIVE_TARGET);
      }
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : "Failed to load policy versions";
      toast({
        variant: "destructive",
        title: "Error loading history",
        description: message,
      });
    } finally {
      setIsLoading(false);
    }
  }, [policyId, toast]);

  useEffect(() => {
    if (!isOpen) return;
    let cancelled = false;
    // Defer async fetch out of the synchronous effect body to satisfy React Compiler rules.
    queueMicrotask(() => {
      if (!cancelled) {
        void fetchVersions();
      }
    });
    return () => {
      cancelled = true;
    };
  }, [isOpen, fetchVersions]);

  const handleOpenChange = (open: boolean) => {
    if (!open) {
      onClose();
    }
  };

  const baseVersion = versions.find((v) => v.id === baseVersionId) ?? versions[0] ?? null;
  const targetVersion =
    targetVersionId === CURRENT_LIVE_TARGET
      ? null
      : (versions.find((v) => v.id === targetVersionId) ?? null);

  const targetDescription = targetVersion ? targetVersion.description : currentDescription;
  const targetSeverity = targetVersion ? targetVersion.severity : currentSeverity;
  const targetLabel = targetVersion ? `Version ${targetVersion.versionNumber}` : "Current Live";

  const handleRollback = async () => {
    if (!baseVersion) return;
    setIsRollingBack(true);
    try {
      const res = await rollbackPolicy({
        templateId: policyId,
        versionId: baseVersion.id,
      });

      if (!res.ok) {
        throw new Error(res.error || "Failed to rollback policy");
      }

      toast({
        title: "Policy restored",
        description: `Restored to version ${baseVersion.versionNumber}. Created version ${res.versionNumber}.`,
      });
      onClose();
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : "Failed to restore version";
      toast({
        variant: "destructive",
        title: "Rollback failed",
        description: message,
      });
    } finally {
      setIsRollingBack(false);
    }
  };

  const diffLines = baseVersion ? computeTextDiff(baseVersion.description, targetDescription) : [];
  const metadataChanges = baseVersion
    ? computePolicyMetadataChanges(baseVersion, {
        severity: targetSeverity,
        action: targetVersion ? targetVersion.action : (currentAction ?? baseVersion.action),
        guidance: targetVersion
          ? targetVersion.guidance
          : (currentGuidance ?? baseVersion.guidance),
        helpUrl: targetVersion ? targetVersion.helpUrl : (currentHelpUrl ?? baseVersion.helpUrl),
      })
    : [];

  return (
    <Dialog open={isOpen} onOpenChange={handleOpenChange}>
      <DialogContent className="max-w-4xl bg-zinc-950 border border-white/10 text-white p-6 max-h-[85vh] flex flex-col">
        <DialogHeader className="pb-2 border-b border-white/10">
          <DialogTitle className="flex items-center gap-2 text-lg">
            <History className="w-5 h-5 text-primary" />
            Version History: {policyName}
          </DialogTitle>
          <DialogDescription className="text-zinc-400">
            Compare any two versions side-by-side or restore a previous version into a new revision.
          </DialogDescription>
        </DialogHeader>

        {isLoading ? (
          <div className="flex flex-col items-center justify-center p-12 text-muted-foreground gap-2">
            <Loader2 className="w-6 h-6 animate-spin text-primary" />
            <span className="text-xs">Loading version history...</span>
          </div>
        ) : versions.length === 0 ? (
          <div className="text-center p-8 text-zinc-400 border border-dashed border-white/10 rounded-lg my-4">
            No previous versions recorded for this policy yet. Edit this policy to start generating
            version history.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 flex-1 min-h-0 pt-3">
            {/* Version List Sidebar */}
            <div className="space-y-2 overflow-y-auto max-h-[50vh] pe-1 border-b md:border-b-0 md:border-e border-white/10 pb-4 md:pb-0">
              <div className="text-xs font-semibold text-zinc-400 uppercase tracking-wider mb-2">
                Versions ({versions.length})
              </div>
              {versions.map((ver) => (
                <button
                  key={ver.id}
                  type="button"
                  onClick={() => setBaseVersionId(ver.id)}
                  aria-pressed={baseVersion?.id === ver.id}
                  aria-label={`Select policy version ${ver.versionNumber}`}
                  data-testid={`version-item-${ver.versionNumber}`}
                  className={`w-full text-left p-2.5 rounded-lg border transition-all text-xs min-h-[44px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
                    baseVersion?.id === ver.id
                      ? "bg-primary/10 border-primary/40 text-white"
                      : "bg-white/5 border-white/5 text-zinc-400 hover:bg-white/10"
                  }`}
                >
                  <div className="flex items-center justify-between font-semibold gap-1">
                    <span>Version {ver.versionNumber}</span>
                    <div className="flex items-center gap-1">
                      {ver.changeType && (
                        <span className="px-1.5 py-0.5 rounded bg-primary/15 text-[10px] text-primary font-mono">
                          {ver.changeType}
                        </span>
                      )}
                      {typeof ver.isActive === "boolean" && (
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                            ver.isActive
                              ? "bg-emerald-500/20 text-emerald-300"
                              : "bg-zinc-700 text-zinc-300"
                          }`}
                        >
                          {ver.isActive ? "ON" : "OFF"}
                        </span>
                      )}
                      <span className="px-1.5 py-0.5 rounded bg-zinc-800 text-[10px] text-zinc-300">
                        {ver.severity}
                      </span>
                    </div>
                  </div>
                  <div
                    className="text-[11px] text-zinc-500 mt-1"
                    title={new Date(ver.createdAt).toLocaleString()}
                  >
                    <TimeAgo date={ver.createdAt} />
                  </div>
                  <div className="text-[11px] text-zinc-400 truncate mt-0.5">
                    by {formatAuthor(ver.editor)}
                  </div>
                </button>
              ))}
            </div>

            {/* Diff and Details View */}
            <div className="md:col-span-2 flex flex-col min-h-0 space-y-3">
              {baseVersion && (
                <>
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between bg-white/5 p-3 rounded-lg border border-white/10 text-xs gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <label htmlFor="compare-base-select" className="text-zinc-400">
                        Compare
                      </label>
                      <select
                        id="compare-base-select"
                        data-testid="compare-base-select"
                        value={baseVersion.id}
                        onChange={(e) => setBaseVersionId(e.target.value)}
                        className="bg-zinc-900 border border-white/15 rounded px-2 py-1 text-white font-mono text-xs"
                      >
                        {versions.map((v) => (
                          <option key={v.id} value={v.id}>
                            v{v.versionNumber}
                            {v.changeType ? ` (${v.changeType})` : ""}
                          </option>
                        ))}
                      </select>
                      <span className="text-zinc-400">with</span>
                      <select
                        id="compare-target-select"
                        data-testid="compare-target-select"
                        aria-label="Compare to target version"
                        value={targetVersionId}
                        onChange={(e) => setTargetVersionId(e.target.value)}
                        className="bg-zinc-900 border border-white/15 rounded px-2 py-1 text-white font-mono text-xs"
                      >
                        <option value={CURRENT_LIVE_TARGET}>Current Live</option>
                        {versions.map((v) => (
                          <option key={v.id} value={v.id}>
                            v{v.versionNumber}
                            {v.changeType ? ` (${v.changeType})` : ""}
                          </option>
                        ))}
                      </select>
                    </div>
                    <Button
                      size="sm"
                      onClick={handleRollback}
                      disabled={isRollingBack}
                      data-testid="restore-version-button"
                      className="gap-1.5 bg-primary hover:bg-primary/90 text-primary-foreground min-h-[44px] text-xs font-medium shrink-0"
                    >
                      {isRollingBack ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <RotateCcw className="w-3.5 h-3.5" />
                      )}
                      Restore Version {baseVersion.versionNumber}
                    </Button>
                  </div>

                  <div className="grid grid-cols-2 gap-3 text-xs flex-1 min-h-0">
                    {/* Base Version */}
                    <div className="flex flex-col border border-white/10 rounded-lg p-3 bg-black/40 overflow-hidden">
                      <div className="flex items-center justify-between pb-2 mb-2 border-b border-white/10">
                        <div>
                          <span className="font-semibold text-zinc-300">
                            Version {baseVersion.versionNumber}
                          </span>
                          <span className="block text-[10px] text-zinc-500">
                            by {formatAuthor(baseVersion.editor)}
                          </span>
                        </div>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 text-zinc-400">
                          {baseVersion.severity}
                        </span>
                      </div>
                      <pre className="text-zinc-300 font-mono text-[11px] whitespace-pre-wrap overflow-y-auto flex-1">
                        {baseVersion.description}
                      </pre>
                    </div>

                    {/* Target Version */}
                    <div className="flex flex-col border border-primary/20 rounded-lg p-3 bg-primary/5 overflow-hidden">
                      <div className="flex items-center justify-between pb-2 mb-2 border-b border-primary/20">
                        <div>
                          <span className="font-semibold text-primary">{targetLabel}</span>
                          {targetVersion && (
                            <span className="block text-[10px] text-zinc-400">
                              by {formatAuthor(targetVersion.editor)}
                            </span>
                          )}
                        </div>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-primary/20 text-primary">
                          {targetSeverity}
                        </span>
                      </div>
                      <pre className="text-zinc-200 font-mono text-[11px] whitespace-pre-wrap overflow-y-auto flex-1">
                        {targetDescription}
                      </pre>
                    </div>
                  </div>

                  {/* Metadata attribute changes */}
                  {metadataChanges.length > 0 && (
                    <div
                      className="flex flex-wrap gap-2 text-[11px] font-mono"
                      data-testid="policy-metadata-diff"
                    >
                      {metadataChanges.map((change) => (
                        <span
                          key={change.field}
                          className="px-2 py-1 rounded border border-amber-500/30 bg-amber-500/10 text-amber-300"
                        >
                          {change.field}: {change.from} → {change.to}
                        </span>
                      ))}
                    </div>
                  )}

                  {/* Line-by-line Text Diff Section */}
                  <div
                    className="border border-white/10 rounded-lg p-3 bg-black/60 text-xs max-h-40 overflow-y-auto"
                    data-testid="policy-diff-output"
                  >
                    <div className="text-[11px] font-semibold text-zinc-400 uppercase tracking-wider mb-2 flex items-center gap-1.5">
                      <ArrowLeftRight className="w-3.5 h-3.5 text-primary" />
                      Differences (v{baseVersion.versionNumber} → {targetLabel})
                    </div>
                    {diffLines.length === 0 || diffLines.every((l) => l.type === "unchanged") ? (
                      <div className="text-zinc-500 italic text-xs">No text differences found.</div>
                    ) : (
                      <div dir="ltr" className="font-mono text-[11px] space-y-0.5 text-left">
                        {diffLines.map((line, idx) => (
                          <div
                            key={idx}
                            className={`px-1.5 py-0.5 rounded ${
                              line.type === "added"
                                ? "bg-emerald-500/20 text-emerald-400"
                                : line.type === "removed"
                                  ? "bg-red-500/20 text-red-400 line-through"
                                  : "text-zinc-500"
                            }`}
                          >
                            <span className="select-none me-2 font-bold">
                              {line.type === "added" ? "+" : line.type === "removed" ? "-" : " "}
                            </span>
                            {line.content || " "}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </>
              )}
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
