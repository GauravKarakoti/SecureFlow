import type { HealthScoreTier } from "./health-score";
import type { SecurityGrade, SecurityGradeBreakdown } from "./security-grade";
import type { EffectiveRepositoryPolicy } from "@/lib/policies/org-inheritance";

export interface WeeklyTrendPoint {
  week: number; // 1 to 8 (1 = 7 weeks ago, 8 = current week)
  weekLabel: string; // e.g. "W1", "Oct 12"
  score: number | null;
}

export interface RepositoryHealthItem {
  id: string;
  fullName: string;
  owner: string;
  hasScans: boolean;
  lastScanAt: string | null;
  openFindings: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
  };
  blockedPrsLast30Days: number;
  medianResolveTimeMs: number | null;
  medianResolveTimeFormatted: string;
  healthScore: number | null;
  healthTier: HealthScoreTier;
  securityGrade: SecurityGrade;
  gradeBreakdown: SecurityGradeBreakdown;
  trend: WeeklyTrendPoint[];
}

export interface RepositoriesOverviewData {
  repositories: RepositoryHealthItem[];
  totalConnected: number;
  averageHealthScore: number | null;
  totalOpenCritical: number;
  totalOpenHigh: number;
  totalBlockedPrs30Days: number;
  cachedAt: number;
}

export interface RepositoryRecentScanItem {
  id: string;
  pullRequestId: string;
  prNumber: number;
  prTitle: string;
  prStatus: string;
  headSha: string | null;
  policyDecision: string;
  riskScore: number;
  scanType: string;
  findingsCount: number;
  durationMs: number | null;
  createdAt: string;
}

export interface RepositoryTriggeredPolicyItem {
  id: string;
  name: string;
  severity: string;
  triggerCount: number;
  openCount: number;
  fixedCount: number;
}

export interface RepositoryOpenVsFixedCounts {
  open: number;
  fixed: number;
  dismissed: number;
  total: number;
  fixRate: number;
}

export interface RepositoryDetailData {
  repository: RepositoryHealthItem;
  recentScans: RepositoryRecentScanItem[];
  openVsFixed: RepositoryOpenVsFixedCounts;
  triggeredPolicies: RepositoryTriggeredPolicyItem[];
  totalScans: number;
  effectivePolicy?: EffectiveRepositoryPolicy | null;
}
