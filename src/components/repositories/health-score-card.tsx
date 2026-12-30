"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { ChevronDown, ChevronUp, ShieldCheck, Wrench } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import type { HealthScoreInput } from "@/lib/repositories/health-score";
import { buildHealthScoreCardModel } from "@/lib/repositories/health-score-remediation";

export interface RepositoryHealthScoreCardProps {
  input: HealthScoreInput;
  repositoryId?: string;
}

const TIER_LABELS: Record<string, string> = {
  EXCELLENT: "Excellent",
  GOOD: "Good",
  NEEDS_ATTENTION: "Needs Attention",
  AT_RISK: "At Risk",
  UNRANKED: "Unranked",
};

export function RepositoryHealthScoreCard({ input, repositoryId }: RepositoryHealthScoreCardProps) {
  const [expanded, setExpanded] = useState(true);
  const model = useMemo(
    () => buildHealthScoreCardModel(input, repositoryId),
    [input, repositoryId],
  );
  const { breakdown, factors, topRemediations, isInitialized } = model;

  return (
    <Card
      className="bg-card/60 border-white/5"
      role="region"
      aria-label="Repository Health Score Breakdown"
      data-testid="health-score-breakdown-card"
    >
      <CardHeader className="flex flex-row items-start justify-between gap-4">
        <div>
          <CardTitle className="text-sm font-mono uppercase tracking-wider flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-primary" />
            Health Score Breakdown
          </CardTitle>
          <CardDescription className="text-xs font-mono">
            Factor deductions from base {breakdown.baseScore} and top remediation actions.
          </CardDescription>
        </div>

        <div className="flex items-center gap-2">
          <Badge variant="outline" className="font-mono text-xs" data-testid="health-score-value">
            {isInitialized ? `${breakdown.score}/100 · ${TIER_LABELS[breakdown.tier]}` : "Unranked"}
          </Badge>
          {isInitialized && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              aria-expanded={expanded}
              aria-controls="health-score-factors-panel"
              onClick={() => setExpanded((prev) => !prev)}
            >
              {expanded ? (
                <>
                  Hide factors
                  <ChevronUp className="w-3.5 h-3.5 ml-1" />
                </>
              ) : (
                <>
                  Show factors
                  <ChevronDown className="w-3.5 h-3.5 ml-1" />
                </>
              )}
            </Button>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4 font-mono text-xs">
        {!isInitialized ? (
          <div
            className="rounded-lg border border-dashed border-white/10 p-5 text-center text-muted-foreground"
            data-testid="health-score-empty"
          >
            No scans recorded yet. Run your first scan to compute factor deductions and remediation
            priorities.
          </div>
        ) : (
          <>
            {expanded && (
              <div
                id="health-score-factors-panel"
                className="space-y-2"
                role="list"
                aria-label="Score deduction factors"
              >
                {factors.map((factor) => (
                  <div
                    key={factor.id}
                    role="listitem"
                    className="flex items-center justify-between rounded-md border border-white/5 bg-zinc-950/50 px-3 py-2"
                  >
                    <div>
                      <div className="text-zinc-200 font-semibold">{factor.label}</div>
                      <div className="text-zinc-500 text-[11px]">{factor.detail}</div>
                    </div>
                    <span
                      className={
                        factor.deduction > 0 ? "text-rose-400 font-bold" : "text-emerald-400"
                      }
                      data-testid={`factor-deduction-${factor.id}`}
                    >
                      {factor.deduction > 0 ? `-${factor.deduction} pts` : "0 pts"}
                    </span>
                  </div>
                ))}
              </div>
            )}

            <div className="space-y-2">
              <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-zinc-400">
                <Wrench className="w-3.5 h-3.5 text-primary" />
                Top Remediation Priorities
              </div>
              <ol className="space-y-2" aria-label="Top remediation actions">
                {topRemediations.map((action) => (
                  <li
                    key={action.id}
                    className="flex items-start justify-between gap-3 rounded-md border border-white/5 bg-zinc-950/40 px-3 py-2"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <Badge variant="secondary" className="text-[10px]">
                          {action.priority}
                        </Badge>
                        {action.targetHref ? (
                          <Link
                            href={action.targetHref}
                            className="text-zinc-100 hover:underline font-semibold"
                          >
                            {action.title}
                          </Link>
                        ) : (
                          <span className="text-zinc-100 font-semibold">{action.title}</span>
                        )}
                      </div>
                      <p className="text-zinc-400 text-[11px] mt-1">{action.description}</p>
                    </div>
                    {action.estimatedGainPoints > 0 && (
                      <span className="text-emerald-400 whitespace-nowrap font-semibold">
                        +{action.estimatedGainPoints} pts
                      </span>
                    )}
                  </li>
                ))}
              </ol>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
