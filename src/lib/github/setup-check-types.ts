import type { PermissionLevel } from "./permissions-audit";

export type RequirementStatus = "OK" | "Missing";

export interface RequiredSetupPermissionSpec {
  key: "contents" | "pull_requests" | "checks";
  label: string;
  required: PermissionLevel;
  requiredLabel: string;
  description: string;
}

export interface RequiredSetupEventSpec {
  event: "pull_request" | "installation" | "installation_repositories";
  label: string;
  description: string;
}

export interface RequiredEnvVarSpec {
  key: string;
  label: string;
  secret: boolean;
  supportsFile?: boolean;
  fallbackKeys?: readonly string[];
  validatePem?: boolean;
}

export const REQUIRED_SETUP_PERMISSIONS: readonly RequiredSetupPermissionSpec[] = [
  {
    key: "contents",
    label: "Contents",
    required: "read",
    requiredLabel: "Read-only",
    description: "Read repository files, manifests, and configuration for scanning.",
  },
  {
    key: "pull_requests",
    label: "Pull requests",
    required: "write",
    requiredLabel: "Read & write",
    description: "Read PR metadata/diffs and post review comments.",
  },
  {
    key: "checks",
    label: "Checks",
    required: "write",
    requiredLabel: "Read & write",
    description: "Create and update Check Runs and merge status verdicts on pull requests.",
  },
] as const;

export const REQUIRED_SETUP_EVENTS: readonly RequiredSetupEventSpec[] = [
  {
    event: "pull_request",
    label: "Pull request",
    description: "Trigger automated scans when pull requests are opened or updated.",
  },
  {
    event: "installation",
    label: "Installation",
    description: "Handle GitHub App installation, suspension, and removal events.",
  },
  {
    event: "installation_repositories",
    label: "Installation repositories",
    description: "Keep connected repositories synced as access changes.",
  },
] as const;

export const REQUIRED_SETUP_ENV_VARS: readonly RequiredEnvVarSpec[] = [
  { key: "GITHUB_APP_ID", label: "GitHub App ID", secret: false },
  {
    key: "GITHUB_PRIVATE_KEY",
    label: "GitHub App Private Key",
    secret: true,
    supportsFile: true,
    validatePem: true,
  },
  {
    key: "GITHUB_WEBHOOK_SECRET",
    label: "GitHub Webhook Secret",
    secret: true,
    supportsFile: true,
  },
  { key: "GITHUB_CLIENT_ID", label: "GitHub OAuth Client ID", secret: false },
  {
    key: "GITHUB_CLIENT_SECRET",
    label: "GitHub OAuth Client Secret",
    secret: true,
    supportsFile: true,
  },
  {
    key: "AUTH_SECRET",
    label: "Auth Session Secret",
    secret: true,
    supportsFile: true,
    fallbackKeys: ["NEXTAUTH_SECRET"],
  },
  {
    key: "DATABASE_URL",
    label: "Database Connection URL",
    secret: true,
    supportsFile: true,
  },
  {
    key: "GROQ_API_KEY",
    label: "LLM API Key",
    secret: true,
    supportsFile: true,
  },
  { key: "NEXT_PUBLIC_APP_URL", label: "Public App URL", secret: false },
] as const;

export interface PermissionCheckResult {
  key: string;
  label: string;
  required: PermissionLevel;
  requiredLabel: string;
  granted: string | null;
  status: RequirementStatus;
  description: string;
  detail: string;
  fixUrl: string;
}

export interface EventCheckResult {
  event: string;
  label: string;
  status: RequirementStatus;
  description: string;
  detail: string;
  fixUrl: string;
}

export interface EnvVarCheckResult {
  key: string;
  label: string;
  secret: boolean;
  present: boolean;
  status: RequirementStatus;
  source: "env" | "file" | "missing";
  validFormat?: boolean;
  detail: string;
}

export interface LastWebhookInfo {
  receivedAt: string | null;
  eventType: string | null;
  outcome: string | null;
  repository: string | null;
  deliveryId: string | null;
}

export interface SetupApiErrorInfo {
  code:
    | "UNCONFIGURED"
    | "NO_INSTALLATION"
    | "RATE_LIMITED"
    | "UNAUTHORIZED"
    | "FORBIDDEN"
    | "NOT_FOUND"
    | "API_ERROR";
  message: string;
  httpStatus?: number;
  rateLimited: boolean;
  retryAfterSeconds?: number;
  resetAt?: string;
}

export type SetupOverallStatus =
  "complete" | "partial" | "failed" | "rate_limited" | "unconfigured";

export interface SetupCheckReport {
  checkedAt: string;
  status: SetupOverallStatus;
  githubApiChecked: boolean;
  hasInstallation: boolean;
  installation: {
    id: number | null;
    accountLogin: string | null;
    accountType: string | null;
    htmlUrl: string | null;
    suspended: boolean;
  } | null;
  app: {
    id: number | null;
    name: string | null;
    slug: string | null;
    htmlUrl: string | null;
  } | null;
  settingsUrls: {
    appSettingsUrl: string;
    installationSettingsUrl: string;
  };
  permissions: PermissionCheckResult[];
  events: EventCheckResult[];
  envVars: EnvVarCheckResult[];
  lastWebhook: LastWebhookInfo;
  error: SetupApiErrorInfo | null;
  summary: {
    permissionsOk: number;
    permissionsTotal: number;
    eventsOk: number;
    eventsTotal: number;
    envOk: number;
    envTotal: number;
    checksPermissionMissing: boolean;
  };
}
