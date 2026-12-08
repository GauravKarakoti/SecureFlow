"use client";

import React, { useEffect, useId, useRef, useState } from "react";
import { AlertCircle, Check, ChevronDown, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { copyTextToClipboard } from "@/lib/clipboard";
import { buildFindingSummaryText, type FindingSummaryInput } from "@/lib/findings/copy-summary";
import { cn } from "@/lib/utils";

export interface CopyFindingSummaryButtonProps {
  finding: FindingSummaryInput;
  /**
   * Compact mode places the snippet opt-in inside an options popover so table/card rows
   * stay concise while keeping keyboard & screen-reader parity.
   */
  compact?: boolean;
  className?: string;
}

type CopyStatus = "idle" | "copied" | "error";

const FEEDBACK_RESET_MS = 2500;

/**
 * Accessible Copy Summary button for finding cards (#2589).
 *
 * Copies a plain-text summary containing Policy, File, Severity, and Remediation
 * with code snippets excluded by default unless the user explicitly checks
 * "Include code snippet". Falls back to `document.execCommand("copy")` when the
 * Clipboard API is unavailable, and announces outcomes via a polite live region.
 */
export function CopyFindingSummaryButton({
  finding,
  compact = false,
  className,
}: CopyFindingSummaryButtonProps) {
  const checkboxId = useId();
  const [includeSnippet, setIncludeSnippet] = useState(false);
  const [status, setStatus] = useState<CopyStatus>("idle");
  const [announcement, setAnnouncement] = useState("");
  const resetTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const hasSnippet = Boolean(finding.codeSnippet && finding.codeSnippet.trim().length > 0);

  useEffect(() => {
    return () => {
      if (resetTimerRef.current) {
        clearTimeout(resetTimerRef.current);
      }
    };
  }, []);

  const scheduleReset = () => {
    if (resetTimerRef.current) {
      clearTimeout(resetTimerRef.current);
    }
    resetTimerRef.current = setTimeout(() => {
      setStatus("idle");
      setAnnouncement("");
    }, FEEDBACK_RESET_MS);
  };

  const handleCopy = async () => {
    const shouldIncludeSnippet = hasSnippet && includeSnippet;
    const summary = buildFindingSummaryText(finding, {
      includeSnippet: shouldIncludeSnippet,
    });

    const result = await copyTextToClipboard(summary);

    if (result.ok) {
      setStatus("copied");
      setAnnouncement(
        shouldIncludeSnippet
          ? "Finding summary with code snippet copied to clipboard."
          : "Finding summary copied to clipboard.",
      );
    } else {
      setStatus("error");
      setAnnouncement("Failed to copy finding summary. Please select and copy manually.");
    }

    scheduleReset();
  };

  const snippetCheckboxControl = (
    <div className="flex items-center gap-2">
      <Checkbox
        id={checkboxId}
        checked={hasSnippet && includeSnippet}
        disabled={!hasSnippet}
        onCheckedChange={(checked) => setIncludeSnippet(checked === true)}
        data-testid="copy-include-snippet-checkbox"
      />
      <label
        htmlFor={checkboxId}
        className={cn(
          "text-xs font-mono select-none cursor-pointer",
          !hasSnippet ? "text-muted-foreground/60 cursor-not-allowed" : "text-muted-foreground",
        )}
      >
        Include code snippet
      </label>
    </div>
  );

  return (
    <div className={cn("inline-flex items-center gap-2", className)}>
      <div className="inline-flex items-center">
        <Button
          type="button"
          variant={status === "error" ? "destructive" : "outline"}
          size="sm"
          onClick={handleCopy}
          aria-label={`Copy summary for ${finding.type} in ${finding.fileLocation}`}
          title={
            hasSnippet && includeSnippet
              ? "Copy plain-text summary (with code snippet)"
              : "Copy plain-text summary (code snippet excluded)"
          }
          data-testid="copy-finding-summary-button"
          className={cn(
            "gap-1.5 font-mono text-xs border-white/10 hover:bg-white/5",
            compact ? "h-7 px-2" : "h-8 px-3",
            compact && "rounded-r-none border-r-0",
            status === "copied" && "border-emerald-500/40 text-emerald-400 hover:text-emerald-300",
          )}
        >
          {status === "copied" ? (
            <>
              <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              <span>Copied</span>
            </>
          ) : status === "error" ? (
            <>
              <AlertCircle className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Copy failed</span>
            </>
          ) : (
            <>
              <Copy className="w-3.5 h-3.5 text-muted-foreground" aria-hidden="true" />
              <span>{compact ? "Copy" : "Copy Summary"}</span>
            </>
          )}
        </Button>

        {compact && (
          <Popover>
            <PopoverTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-label={`Copy summary options for ${finding.fileLocation}`}
                title="Copy options"
                data-testid="copy-finding-summary-options"
                className="h-7 px-1.5 rounded-l-none border-white/10 hover:bg-white/5"
              >
                <ChevronDown className="w-3.5 h-3.5 text-muted-foreground" aria-hidden="true" />
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-64 p-3 space-y-2">
              <div className="text-xs font-semibold text-foreground">Copy Summary Options</div>
              {snippetCheckboxControl}
              <p className="text-[11px] text-muted-foreground leading-snug">
                {hasSnippet
                  ? "Code snippets are excluded by default so pasted ticket summaries stay concise."
                  : "No code snippet was captured for this finding."}
              </p>
            </PopoverContent>
          </Popover>
        )}
      </div>

      {!compact && snippetCheckboxControl}

      <span
        role="status"
        aria-live="polite"
        aria-atomic="true"
        data-testid="copy-finding-summary-status"
        className="sr-only"
      >
        {announcement}
      </span>
    </div>
  );
}

export default CopyFindingSummaryButton;
