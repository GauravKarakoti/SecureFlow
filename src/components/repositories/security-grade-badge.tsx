"use client";

import React from "react";
import { ShieldCheck, ShieldAlert, OctagonAlert, CircleDashed } from "lucide-react";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import type { SecurityGrade, SecurityGradeBreakdown } from "@/lib/repositories/security-grade";

interface SecurityGradeBadgeProps {
  grade: SecurityGrade;
  breakdown?: SecurityGradeBreakdown | undefined;
  size?: "sm" | "lg";
}

function getGradeVisualConfig(grade: SecurityGrade) {
  switch (grade) {
    case "A":
      return {
        label: "Low Risk",
        badgeClass: "bg-emerald-500/15 text-emerald-400 border-emerald-500/35",
        letterClass: "bg-emerald-500/25 text-emerald-300 border-emerald-400/40",
        Icon: ShieldCheck,
      };
    case "B":
      return {
        label: "Guarded",
        badgeClass: "bg-cyan-500/15 text-cyan-400 border-cyan-500/35",
        letterClass: "bg-cyan-500/25 text-cyan-300 border-cyan-400/40",
        Icon: ShieldCheck,
      };
    case "C":
      return {
        label: "Moderate Risk",
        badgeClass: "bg-amber-500/15 text-amber-400 border-amber-500/35",
        letterClass: "bg-amber-500/25 text-amber-300 border-amber-400/40",
        Icon: ShieldAlert,
      };
    case "D":
      return {
        label: "High Risk",
        badgeClass: "bg-orange-500/15 text-orange-400 border-orange-500/35",
        letterClass: "bg-orange-500/25 text-orange-300 border-orange-400/40",
        Icon: ShieldAlert,
      };
    case "F":
      return {
        label: "Critical Risk",
        badgeClass: "bg-rose-500/15 text-rose-400 border-rose-500/35",
        letterClass: "bg-rose-500/25 text-rose-300 border-rose-400/40",
        Icon: OctagonAlert,
      };
    case "N/A":
    default:
      return {
        label: "Never Scanned",
        badgeClass: "bg-zinc-800/80 text-zinc-300 border-zinc-700",
        letterClass: "bg-zinc-700/70 text-zinc-200 border-zinc-600",
        Icon: CircleDashed,
      };
  }
}

export function SecurityGradeBadge({ grade, breakdown, size = "sm" }: SecurityGradeBadgeProps) {
  const { label, badgeClass, letterClass, Icon } = getGradeVisualConfig(grade);
  const displayLabel = breakdown?.label ?? label;
  const scoreText =
    breakdown && breakdown.score !== null ? `${breakdown.score}/100` : "No scans yet";
  const ariaLabel =
    grade === "N/A"
      ? `Security Grade N/A: ${displayLabel}`
      : `Security Grade ${grade}: ${displayLabel} (${scoreText})`;

  return (
    <TooltipProvider delayDuration={150}>
      <Tooltip>
        <TooltipTrigger asChild>
          <button
            type="button"
            aria-label={ariaLabel}
            className={`inline-flex items-center gap-2 rounded-md border font-mono transition-opacity hover:opacity-90 focus:outline-none focus:ring-2 focus:ring-primary/50 ${badgeClass} ${
              size === "lg" ? "px-3 py-1.5 text-sm" : "px-2 py-1 text-xs"
            }`}
          >
            <Icon
              className={size === "lg" ? "w-4 h-4 shrink-0" : "w-3.5 h-3.5 shrink-0"}
              aria-hidden="true"
            />
            <span
              className={`inline-flex items-center justify-center rounded border font-bold ${letterClass} ${
                size === "lg"
                  ? "px-2 py-0.5 text-sm min-w-[2rem]"
                  : "px-1.5 py-0.5 text-[11px] min-w-[1.5rem]"
              }`}
            >
              {grade}
            </span>
            <span className="font-medium whitespace-nowrap">{displayLabel}</span>
          </button>
        </TooltipTrigger>

        <TooltipContent className="w-72 p-3 text-xs font-mono bg-zinc-950 text-zinc-100 border border-white/10 shadow-xl z-50 space-y-2">
          <div className="flex items-center justify-between border-b border-white/10 pb-1.5">
            <span className="font-bold text-zinc-100">
              Grade {grade} · {displayLabel}
            </span>
            <span className="text-zinc-400">{scoreText}</span>
          </div>

          {grade === "N/A" || !breakdown || breakdown.score === null ? (
            <p className="text-zinc-400 leading-relaxed">
              This repository has never been scanned. Run a scan to calculate its A–F security
              grade.
            </p>
          ) : (
            <div className="space-y-2">
              <div className="flex justify-between text-[11px]">
                <span className="text-zinc-400">Base Score</span>
                <span>{breakdown.baseScore} pts</span>
              </div>
              <div className="flex justify-between text-[11px]">
                <span className="text-zinc-400">Open Findings ({breakdown.openFindingCount})</span>
                <span className="text-rose-400">-{breakdown.totalDeductions} pts</span>
              </div>

              <div className="border-t border-white/10 pt-1.5 space-y-1">
                <div className="text-[10px] uppercase tracking-wider text-zinc-400">
                  By Severity (weighted)
                </div>
                <div className="grid grid-cols-2 gap-x-3 gap-y-0.5 text-[11px]">
                  <span>Critical: {breakdown.bySeverity.critical.count}</span>
                  <span className="text-right text-zinc-300">
                    -{breakdown.bySeverity.critical.penalty} pts
                  </span>
                  <span>High: {breakdown.bySeverity.high.count}</span>
                  <span className="text-right text-zinc-300">
                    -{breakdown.bySeverity.high.penalty} pts
                  </span>
                  <span>Medium: {breakdown.bySeverity.medium.count}</span>
                  <span className="text-right text-zinc-300">
                    -{breakdown.bySeverity.medium.penalty} pts
                  </span>
                  <span>Low: {breakdown.bySeverity.low.count}</span>
                  <span className="text-right text-zinc-300">
                    -{breakdown.bySeverity.low.penalty} pts
                  </span>
                </div>
              </div>

              <div className="border-t border-white/10 pt-1.5 space-y-1">
                <div className="text-[10px] uppercase tracking-wider text-zinc-400">
                  By Age Multiplier
                </div>
                <div className="grid grid-cols-2 gap-x-2 gap-y-0.5 text-[11px] text-zinc-300">
                  <span>&lt;7d (1.0x): {breakdown.byAge.under7d}</span>
                  <span>7–29d (1.25x): {breakdown.byAge.days7To29}</span>
                  <span>30–89d (1.5x): {breakdown.byAge.days30To89}</span>
                  <span>90+d (2.0x): {breakdown.byAge.days90Plus}</span>
                </div>
              </div>
            </div>
          )}
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
