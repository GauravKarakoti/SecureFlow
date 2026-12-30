export interface AffectedRepositoryCount {
  repositoryId: string;
  repositoryFullName: string;
  count: number;
}

export type SecretTrendDirection = "up" | "down" | "flat";

export interface SecretInventoryEntry {
  secretType: string;
  label: string;
  provider: string;
  totalCount: number;
  openCount: number;
  resolvedCount: number;
  previousCount: number;
  delta: number;
  trendPercent: number;
  trendDirection: SecretTrendDirection;
  repositoryCount: number;
  topRepositories: AffectedRepositoryCount[];
}

export interface SecretProviderSummary {
  provider: string;
  totalCount: number;
  openCount: number;
  previousCount: number;
  delta: number;
  trendPercent: number;
  trendDirection: SecretTrendDirection;
  secretTypeCount: number;
  repositoryCount: number;
}

export interface SecretInventoryTimelinePoint {
  date: string;
  count: number;
}

export interface SecretFindingSummary {
  id: string;
  secretType: string;
  secretLabel: string;
  provider: string;
  severity: string;
  repositoryId: string;
  repositoryFullName: string;
  fileLocation: string;
  lineStart: number | null;
  pullRequestNumber: number | null;
  status: string;
  createdAt: string;
}

export interface SecretRepositoryOption {
  id: string;
  fullName: string;
}

export interface SecretInventoryAnalyticsResponse {
  inventory: SecretInventoryEntry[];
  providers: SecretProviderSummary[];
  timeline: SecretInventoryTimelinePoint[];
  findings: SecretFindingSummary[];
  repositories: SecretRepositoryOption[];
  summary: {
    totalFindings: number;
    openFindings: number;
    resolvedFindings: number;
    previousTotalFindings: number;
    delta: number;
    trendPercent: number;
    trendDirection: SecretTrendDirection;
    detectedSecretTypes: number;
    trackedSecretTypes: number;
    affectedRepositories: number;
    topProvider: string | null;
    topSecretType: string | null;
  };
  filter: {
    repositoryId: string;
    provider: string;
    secretType: string | null;
    days: number | null;
    startDate: string;
    endDate: string;
    previousStartDate: string;
    previousEndDate: string;
  };
}

export function buildSecretInventoryCsvRows(
  entries: readonly SecretInventoryEntry[],
): Array<Record<string, unknown>> {
  return entries.map((entry) => ({
    "Secret Type ID": entry.secretType,
    "Secret Type": entry.label,
    Provider: entry.provider,
    "Total Count": entry.totalCount,
    "Open Count": entry.openCount,
    "Resolved Or Dismissed Count": entry.resolvedCount,
    "Previous Period Count": entry.previousCount,
    Change: entry.delta,
    "Trend Direction": entry.trendDirection,
    "Trend (%)": entry.trendPercent,
    "Repositories Affected": entry.repositoryCount,
    "Top Affected Repositories": entry.topRepositories
      .map((repo) => `${repo.repositoryFullName} (${repo.count})`)
      .join("; "),
  }));
}
