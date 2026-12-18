export type ScanMode = "onSave" | "onDemand" | "off";

export type FindingSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface CliViolation {
  line: number;
  endLine?: number;
  text?: string;
  reason?: string;
  explanation?: string;
  remediation?: string;
  guidance?: string;
  fix?: string;
  severity?: FindingSeverity | string;
  ruleId?: string;
  helpUrl?: string;
}

export interface CliFileScanResult {
  path: string;
  violations?: CliViolation[];
}

export interface ParsedFinding {
  filePath: string;
  line: number;
  endLine: number;
  severity: FindingSeverity;
  ruleId: string;
  title: string;
  explanation: string;
  suggestedFix: string;
  helpUrl?: string;
  maskedSnippet?: string;
}

export interface WorkspacePolicyConfig {
  hasSecureFlowJson: boolean;
  hasSecureFlowIgnore: boolean;
  secureFlowJsonPath: string | null;
  secureFlowIgnorePath: string | null;
  ignorePatterns: string[];
  disabledRules: Set<string>;
}

export type CliRunOutcome =
  | {
      ok: true;
      findings: ParsedFinding[];
    }
  | {
      ok: false;
      errorType: "CLI_NOT_FOUND" | "IGNORED" | "EXECUTION_ERROR" | "PARSE_ERROR";
      message: string;
    };
