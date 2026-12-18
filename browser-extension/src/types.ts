export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface TopFindingSummary {
  id: string;
  type: string;
  severity: Severity;
  fileLocation: string;
  lineStart: number | null;
  lineEnd: number | null;
}

export interface PrSummaryResponse {
  connected: true;
  scanned: boolean;
  repository: string;
  prNumber: number;
  verdict: "PASS" | "REVIEW" | "BLOCK" | "PENDING" | string;
  status: string;
  riskScore: number;
  scannedAt?: string;
  severityCounts: Record<Severity, number>;
  totalFindings: number;
  topFindings: TopFindingSummary[];
  missionControlUrl: string;
}

export interface ExtensionSettings {
  serverUrl: string;
  apiToken: string;
}

export type FetchSummaryOutcome =
  | { status: "ok"; data: PrSummaryResponse }
  | { status: "not_connected" }
  | { status: "missing_token"; message: string }
  | { status: "invalid_token"; message: string }
  | { status: "error"; message: string };
