export const APPROVAL_SEVERITY_OPTIONS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
export type ApprovalSeverity = (typeof APPROVAL_SEVERITY_OPTIONS)[number];

export const APPROVER_ROLE_OPTIONS = ["OWNER", "ADMIN", "TRIAGER"] as const;
export type ApproverRole = (typeof APPROVER_ROLE_OPTIONS)[number];

export interface DismissalApprovalPolicyDto {
  id: string;
  scopeKey: string;
  enabled: boolean;
  requiredSeverities: ApprovalSeverity[];
  approverRoles: ApproverRole[];
  approverUserIds: string[];
  updatedById: string | null;
  createdAt: string | null;
  updatedAt: string | null;
}

export const DEFAULT_DISMISSAL_APPROVAL_POLICY: DismissalApprovalPolicyDto = {
  id: "default",
  scopeKey: "default",
  enabled: false,
  requiredSeverities: ["CRITICAL", "HIGH"],
  approverRoles: ["OWNER", "ADMIN"],
  approverUserIds: [],
  updatedById: null,
  createdAt: null,
  updatedAt: null,
};

export interface ApproverCandidateDto {
  id: string;
  name: string | null;
  email: string | null;
  codename: string | null;
  role: string;
}
