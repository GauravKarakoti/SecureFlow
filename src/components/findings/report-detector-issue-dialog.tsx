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

function inferClientFileType(fileLocation?: string | null): string {
  if (!fileLocation || typeof fileLocation !== "string") return "unknown";
  const base = fileLocation.trim().split(/[/\\]/).pop() ?? "";
  if (!base) return "unknown";
  const lower = base.toLowerCase();
  if (lower.startsWith(".env")) return ".env";
  if (lower === "dockerfile" || lower === "jenkinsfile" || lower === "makefile") {
    return lower;
  }
  const dotIdx = base.lastIndexOf(".");
  return dotIdx > 0 && dotIdx < base.length - 1 ? base.slice(dotIdx).toLowerCase() : "extensionless";
}

function inferClientLanguage(fileLocation?: string | null, explicit?: string | null): string {
  if (explicit && explicit.trim()) return explicit.trim().toLowerCase();
  const ext = inferClientFileType(fileLocation);
  const map: Record<string, string> = {
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".py": "python",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".c": "c",
    ".cpp": "cpp",
    ".h": "c",
    ".hpp": "cpp",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".tf": "hcl",
  };
  return map[ext] ?? "unknown";
}

function buildClientDetectorDraft(finding: DetectorIssueReportInput) {
  const ruleId =
    finding.suppressionRuleId?.trim() ||
    finding.tag?.trim() ||
    finding.cwe?.trim() ||
    finding.type ||
    "SECURITY_FINDING";
  const language = inferClientLanguage(finding.fileLocation, finding.language);
  const framework = finding.framework?.trim() ? finding.framework.trim().toLowerCase() : undefined;
  const fileType = inferClientFileType(finding.fileLocation);
  const langDisplay = framework ? `${language} (${framework})` : language;
  const severity = (finding.severity || "UNKNOWN").trim().toUpperCase();
  const cweDisplay = finding.cwe?.trim() || "None";
  const rawTitle = `[Detector Issue] ${ruleId} in ${langDisplay}`;
  const title = rawTitle.length > 120 ? `${rawTitle.slice(0, 117)}...` : rawTitle;

  const maskedContext = anonymizeDetectorContext(finding.codeSnippet, 700);
  const maskedReason = anonymizeDetectorContext(finding.explanation, 300);
  const contextFenceLang =
    /^[a-z0-9_-]+$/i.test(language) && language !== "unknown" ? language : "";

  const bodyLines = [
    "### Detector Issue Summary",
    "",
    `- **Rule ID:** \`${ruleId}\``,
    `- **Finding Type:** ${finding.type || "UNKNOWN"}`,
    `- **Severity:** ${severity}`,
    `- **CWE:** ${cweDisplay}`,
    `- **Language:** ${langDisplay}`,
    `- **File Type:** \`${fileType}\``,
    "",
    "### Issue Category",
    "- [ ] False positive (safe code flagged)",
    "- [ ] Wrong severity or explanation",
    "- [ ] Missed context / framework pattern",
    "",
    "### Masked Context",
    `\`\`\`${contextFenceLang}`,
    maskedContext || "(No code context attached)",
    "```",
  ];

  if (maskedReason) {
    bodyLines.push("", "### Detector Explanation (Masked)", maskedReason);
  }

  bodyLines.push(
    "",
    "### Expected Behavior",
    "<!-- Describe why this detector result was inaccurate before submitting. -->",
    "",
  );

  return {
    title,
    body: bodyLines.join("\n"),
    ruleId,
    language,
    framework,
    fileType,
    isPrivateRepo: Boolean(finding.isPrivateRepo),
  };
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
  const initialDraft = useMemo(() => buildClientDetectorDraft(finding), [finding]);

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
    <Dialog onOpenChange={handleOpenChange} open={open}>
      <DialogTrigger asChild onClick={(e) => e.stopPropagation()}>
        {triggerButton || (
          <Button className={buttonClass} data-testid="report-detector-issue-button" size="sm" type="button" variant="outline">
            <Flag aria-hidden="true" className="w-3.5 h-3.5"/>
            <span>Report detector issue</span>
          </Button>
        )}
      </DialogTrigger>

      <DialogContent className="max-w-2xl bg-background border-border text-foreground" data-testid="report-detector-issue-dialog" onClick={(e) => e.stopPropagation()}
      >
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-lg">
            <Flag aria-hidden="true" className="w-5 h-5 text-amber-500"/>
            Report Detector Issue
          </DialogTitle>
          <DialogDescription className="text-xs text-muted-foreground">
            Review and edit this anonymized report before opening a prefilled GitHub issue. Nothing
            is sent until you open the link and submit on GitHub.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <Badge className="font-mono text-xs" data-testid="detector-rule-badge" variant="secondary">
              Rule: {initialDraft.ruleId}
            </Badge>
            <Badge className="font-mono text-xs" data-testid="detector-language-badge" variant="outline">
              Language:{" "}
              {initialDraft.framework
                ? `${initialDraft.language} (${initialDraft.framework})`
                : initialDraft.language}
            </Badge>
            <Badge className="font-mono text-xs" variant="outline">
              File type: {initialDraft.fileType}
            </Badge>
          </div>

          {initialDraft.isPrivateRepo && (
            <div
              role="alert"
              data-testid="private-repo-warning"
              className="flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-800 dark:text-amber-200"
            >
              <AlertTriangle aria-hidden="true" className="w-4 h-4 shrink-0 mt-0.5 text-amber-500"/>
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

          {draftHasPotentialSecret && (
            <div
              role="alert"
              data-testid="draft-secret-warning"
              className="flex items-center justify-between gap-3 rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-700 dark:text-red-300"
            >
              <div className="flex items-start gap-2">
                <ShieldAlert aria-hidden="true" className="w-4 h-4 shrink-0 mt-0.5"/>
                <span>
                  Your edited text may contain a secret or credential. Mask it before opening
                  GitHub.
                </span>
              </div>
              <Button className="shrink-0 text-xs h-7" onClick={handleRemask} size="sm" type="button" variant="outline">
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
            <Input data-testid="detector-issue-title-input" id="detector-issue-title" onChange={(e) => setTitle(e.target.value)}
              value={title}
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="detector-issue-body"
              className="text-xs font-medium text-foreground block"
            >
              Anonymized Report Body (Editable)
            </label>
            <Textarea data-testid="detector-issue-body-input" id="detector-issue-body" onChange={(e) => setBody(e.target.value)}
              value={body}
              rows={11}
              className="font-mono text-xs leading-relaxed"
            />
          </div>
        </div>

        <DialogFooter className="flex flex-col-reverse sm:flex-row sm:items-center sm:justify-between gap-2 pt-2">
          <Button className="gap-1.5 text-xs text-muted-foreground" onClick={handleReset} size="sm" type="button" variant="ghost">
            <RotateCcw aria-hidden="true" className="w-3.5 h-3.5"/>
            Reset draft
          </Button>

          <div className="flex items-center gap-2 justify-end">
            <DialogClose asChild>
              <Button size="sm" type="button" variant="outline">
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
              <ExternalLink aria-hidden="true" className="w-3.5 h-3.5"/>
            </a>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}