export const LOW_CONFIDENCE_THRESHOLD = 5;

export interface RuleDismissalMetric {
  ruleId: string;
  source: "deterministic" | "ai";
  totalCount: number;
  dismissedFalsePositiveCount: number;
  confirmedOrFixedCount: number;
  otherDismissedCount: number;
  openCount: number;
  dismissalRate: number;
  lowConfidence: boolean;
}

export interface PromptVersionDismissalMetric {
  promptVersion: string;
  totalCount: number;
  dismissedFalsePositiveCount: number;
  confirmedOrFixedCount: number;
  otherDismissedCount: number;
  openCount: number;
  dismissalRate: number;
  confirmationRate: number;
  lowConfidence: boolean;
}

export interface RuleRepositoryOption {
  id: string;
  fullName: string;
}

export interface RuleDismissalAnalyticsResponse {
  rules: RuleDismissalMetric[];
  promptVersions?: PromptVersionDismissalMetric[];
  repositories: RuleRepositoryOption[];
  summary: {
    totalRules: number;
    totalFindings: number;
    totalDismissedFalsePositive: number;
    totalConfirmedOrFixed: number;
    overallDismissalRate: number;
    lowConfidenceRules: number;
    minFindingsForConfidence: number;
  };
  filter: {
    repositoryId: string;
    days: number | null;
    startDate: string;
    endDate: string;
  };
}
