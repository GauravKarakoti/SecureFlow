import React from "react";
import { Badge } from "@/components/ui/badge";
import { DEFAULT_CONFIDENCE, normalizeConfidence, type ConfidenceLevel } from "@/lib/confidence";

const CONFIDENCE_STYLES: Record<ConfidenceLevel, string> = {
  HIGH: "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300",
  MEDIUM: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300",
  LOW: "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300",
};

interface ConfidenceBadgeProps {
  confidence?: string | null;
  reason?: string | null;
  className?: string;
}

/**
 * Renders a normalized confidence badge (HIGH, MEDIUM, LOW) with optional rationale tooltip.
 */
export function ConfidenceBadge({ confidence, reason, className = "" }: ConfidenceBadgeProps) {
  const level = normalizeConfidence(confidence, DEFAULT_CONFIDENCE);
  const trimmedReason = typeof reason === "string" && reason.trim() ? reason.trim() : null;
  const title = trimmedReason ? `${level} confidence: ${trimmedReason}` : `${level} confidence`;

  return (
    <Badge
      variant="outline"
      className={`font-mono text-[10px] shrink-0 ${CONFIDENCE_STYLES[level]} ${className}`}
      title={title}
      data-testid="finding-confidence"
      aria-label={`${level} confidence`}
    >
      {level} confidence
    </Badge>
  );
}
