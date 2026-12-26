"use client";

import React, { useMemo, useState } from "react";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { AlertTriangle, ExternalLink, Flag, RotateCcw, ShieldAlert } from "lucide-react";
import {
  anonymizeDetectorContext,
  buildDetectorIssueReport,
  buildPrefilledGitHubIssueUrl,
  detectPotentialSecretInDraft,
  type DetectorIssueReportInput,
} from "@/lib/findings/detector-issue-report";

export interface ReportDetectorIssueDialogProps {
  finding: DetectorIssueReportInput;
  triggerButton?: React.ReactNode;
  className?: string;
  variant?: "table" | "detail";
}

/**
 * Prepares an anonymized, user-editable detector issue draft and opens a prefilled
 * GitHub issue link only when the user explicitly clicks the outbound link (#3079).
 * Never transmits any data automatically.
 */
export default function ReportDetectorIssueDialog({
  finding,
  triggerButton,
  className = "",
  variant = "detail",
}: ReportDetectorIssueDialogProps) {
  const initialDraft = useMemo(() => buildDetectorIssueReport(finding), [finding]);

  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState(initialDraft.title);
  const [body, setBody] = useState(initialDraft.body);

  const handleOpenChange = (nextOpen: boolean) => {
    if (nextOpen) {
      setTitle(initialDraft.title);
      setBody(initialDraft.body);
    }
    setOpen(nextOpen);
  };

  const handleReset = () => {
    setTitle(initialDraft.title);
    setBody(initialDraft.body);
  };

  const handleRemask = () => {
    setTitle(anonymizeDetectorContext(title, 120));
    setBody(anonymizeDetectorContext(body, 4000));
  };

  const draftHasPotentialSecret = useMemo(
    () => detectPotentialSecretInDraft(title) || detectPotentialSecretInDraft(body),
    [title, body],
  );

  const prefilledUrl = useMemo(() => buildPrefilledGitHubIssueUrl({ title, body }), [title, body]);

  const buttonClass =
    variant === "detail"
      ? `gap-1.5 font-mono text-xs border-amber-500/30 text-amber-700 dark:text-amber-300 hover:bg-amber-500/10 w-full sm:w-auto ${className}`
      : `gap-1.5 font-mono text-xs border-amber-500/30 text-amber-700 dark:text-amber-300 hover:bg-amber-500/10 ${className}`;

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogTrigger asChild onClick={(e) => e.stopPropagation()}>
        {triggerButton || (
          <Button
            type="button"
            size="sm"
            variant="outline"
            className={buttonClass}
            data-testid="report-detector-issue-button"
          >
            <Flag className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Report detector issue</span>
          </Button>
        )}
      </DialogTrigger>

      <DialogContent
        className="max-w-2xl bg-background border-border text-foreground"
        data-testid="report-detector-issue-dialog"
        onClick={(e) => e.stopPropagation()}
      >
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-lg">
            <Flag className="w-5 h-5 text-amber-500" aria-hidden="true" />
            Report Detector Issue
          </DialogTitle>
          <DialogDescription className="text-xs text-muted-foreground">
            Review and edit this anonymized report before opening a prefilled GitHub issue. Nothing
            is sent until you open the link and submit on GitHub.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          {/* Anonymized metadata summary */}
          <div className="flex flex-wrap items-center gap-2">
            <Badge
              variant="secondary"
              className="font-mono text-xs"
              data-testid="detector-rule-badge"
            >
              Rule: {initialDraft.ruleId}
            </Badge>
            <Badge
              variant="outline"
              className="font-mono text-xs"
              data-testid="detector-language-badge"
            >
              Language:{" "}
              {initialDraft.framework
                ? `${initialDraft.language} (${initialDraft.framework})`
                : initialDraft.language}
            </Badge>
            <Badge variant="outline" className="font-mono text-xs">
              File type: {initialDraft.fileType}
            </Badge>
          </div>

          {/* Private repository extra warning */}
          {initialDraft.isPrivateRepo && (
            <div
              role="alert"
              data-testid="private-repo-warning"
              className="flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-800 dark:text-amber-200"
            >
              <AlertTriangle
                className="w-4 h-4 shrink-0 mt-0.5 text-amber-500"
                aria-hidden="true"
              />
              <div>
                <p className="font-semibold">Private repository warning</p>
                <p className="mt-0.5 leading-relaxed">
                  This finding originates from a private repository. Repository names and paths are
                  omitted, and snippets are masked, but please review the text carefully so no
                  proprietary code or internal details are shared publicly on GitHub.
                </p>
              </div>
            </div>
          )}

          {/* Live edit secret guard */}
          {draftHasPotentialSecret && (
            <div
              role="alert"
              data-testid="draft-secret-warning"
              className="flex items-center justify-between gap-3 rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-700 dark:text-red-300"
            >
              <div className="flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>
                  Your edited text may contain a secret or credential. Mask it before opening
                  GitHub.
                </span>
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={handleRemask}
                className="shrink-0 text-xs h-7"
              >
                Mask secrets
              </Button>
            </div>
          )}

          <div className="space-y-1.5">
            <label
              htmlFor="detector-issue-title"
              className="text-xs font-medium text-foreground block"
            >
              Issue Title
            </label>
            <Input
              id="detector-issue-title"
              data-testid="detector-issue-title-input"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="detector-issue-body"
              className="text-xs font-medium text-foreground block"
            >
              Anonymized Report Body (Editable)
            </label>
            <Textarea
              id="detector-issue-body"
              data-testid="detector-issue-body-input"
              value={body}
              onChange={(e) => setBody(e.target.value)}
              rows={11}
              className="font-mono text-xs leading-relaxed"
            />
          </div>
        </div>

        <DialogFooter className="flex flex-col-reverse sm:flex-row sm:items-center sm:justify-between gap-2 pt-2">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={handleReset}
            className="gap-1.5 text-xs text-muted-foreground"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            Reset draft
          </Button>

          <div className="flex items-center gap-2 justify-end">
            <DialogClose asChild>
              <Button type="button" variant="outline" size="sm">
                Cancel
              </Button>
            </DialogClose>
            <a
              href={prefilledUrl}
              target="_blank"
              rel="noopener noreferrer"
              data-testid="open-prefilled-issue-link"
              className="inline-flex items-center justify-center gap-1.5 rounded-md bg-primary px-3.5 py-2 text-xs font-semibold text-primary-foreground shadow-sm hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <span>Open prefilled GitHub issue</span>
              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            </a>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
