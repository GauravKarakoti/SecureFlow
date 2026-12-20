"use client";

import React, { useState } from "react";
import { AlertTriangle, Check, Copy, History, KeyRound } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  buildSecretHistoryRewriteGuidance,
  isSecretFindingType,
} from "@/lib/findings/secret-history-rewrite";

export interface SecretHistoryRewriteCardProps {
  findingType?: string | null;
  fileLocation?: string | null;
  compact?: boolean;
}

function CopyCommandRow({
  label,
  command,
  testId,
}: {
  label: string;
  command: string;
  testId: string;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    void navigator.clipboard?.writeText?.(command);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-mono text-muted-foreground">{label}</span>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={handleCopy}
          data-testid={`${testId}-copy`}
          aria-label={`Copy ${label}`}
          className="h-6 px-2 text-[11px] text-amber-300 hover:text-amber-100 hover:bg-amber-500/10 gap-1"
        >
          {copied ? (
            <>
              <Check className="w-3 h-3 text-emerald-400" aria-hidden="true" />
              <span className="text-emerald-400">Copied</span>
            </>
          ) : (
            <>
              <Copy className="w-3 h-3" aria-hidden="true" />
              <span>Copy</span>
            </>
          )}
        </Button>
      </div>
      <pre
        data-testid={testId}
        className="overflow-x-auto rounded-lg border border-white/10 bg-black/40 px-3 py-2 text-xs font-mono text-amber-100"
      >
        <code>{command}</code>
      </pre>
    </div>
  );
}

export default function SecretHistoryRewriteCard({
  findingType,
  fileLocation,
  compact = false,
}: SecretHistoryRewriteCardProps) {
  if (!isSecretFindingType(findingType)) {
    return null;
  }

  const guidance = buildSecretHistoryRewriteGuidance({ fileLocation });

  return (
    <div
      data-testid="secret-history-rewrite-card"
      className={`rounded-xl border border-amber-500/30 bg-amber-950/15 ${compact ? "p-4" : "p-5"} space-y-4`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-xs font-bold text-amber-300 uppercase tracking-widest flex items-center gap-2">
          <History className="w-4 h-4 text-amber-400" aria-hidden="true" />
          Git History Rewrite Guidance
        </h4>
        <Badge
          variant="outline"
          className="font-mono text-[10px] border-amber-500/40 bg-amber-500/10 text-amber-300"
        >
          Target: {guidance.filePath}
        </Badge>
      </div>

      <div
        role="alert"
        data-testid="history-rewrite-exposure-warning"
        className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200"
      >
        <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" aria-hidden="true" />
        <span>
          <strong>Warning:</strong> {guidance.warning}
        </span>
      </div>

      <ol className="space-y-3 text-xs text-foreground/90">
        <li
          data-testid="history-rewrite-step-1"
          className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 space-y-1"
        >
          <div className="font-semibold text-amber-200 flex items-center gap-1.5">
            <KeyRound className="w-3.5 h-3.5 text-amber-300" aria-hidden="true" />
            1. {guidance.steps[0]!.title}
          </div>
          <p className="text-muted-foreground leading-relaxed">{guidance.steps[0]!.description}</p>
        </li>

        <li data-testid="history-rewrite-step-2" className="space-y-2.5">
          <div className="font-semibold text-foreground">2. {guidance.steps[1]!.title}</div>
          <p className="text-muted-foreground leading-relaxed">{guidance.steps[1]!.description}</p>
          <div className="space-y-2">
            <CopyCommandRow
              label="git filter-repo (remove file from history)"
              command={guidance.gitFilterRepoFileCommand}
              testId="cmd-filter-repo-file"
            />
            <CopyCommandRow
              label="git filter-repo (scrub secret text via replacements.txt)"
              command={guidance.gitFilterRepoReplaceCommand}
              testId="cmd-filter-repo-text"
            />
            <CopyCommandRow
              label="BFG Repo-Cleaner (remove file from mirror clone)"
              command={guidance.bfgFileCommand}
              testId="cmd-bfg-file"
            />
            <CopyCommandRow
              label="BFG Repo-Cleaner (scrub secret text via replacements.txt)"
              command={guidance.bfgReplaceCommand}
              testId="cmd-bfg-text"
            />
            <CopyCommandRow
              label="Expire reflogs & repack before pushing"
              command={guidance.cleanupGcCommand}
              testId="cmd-git-gc"
            />
          </div>
        </li>

        <li data-testid="history-rewrite-step-3" className="space-y-2">
          <div className="font-semibold text-foreground">3. {guidance.steps[2]!.title}</div>
          <p className="text-muted-foreground leading-relaxed">{guidance.steps[2]!.description}</p>
          <CopyCommandRow
            label="Force-push rewritten refs safely"
            command={guidance.forcePushCommand}
            testId="cmd-force-push"
          />
        </li>

        <li data-testid="history-rewrite-step-4" className="space-y-1">
          <div className="font-semibold text-foreground">4. {guidance.steps[3]!.title}</div>
          <p className="text-muted-foreground leading-relaxed">{guidance.steps[3]!.description}</p>
        </li>
      </ol>
    </div>
  );
}
