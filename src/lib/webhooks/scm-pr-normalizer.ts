import {
  BITBUCKET_EVENT_HEADER,
  BITBUCKET_SIGNATURE_HEADER,
  isTrackedBitbucketEvent,
  parseBitbucketEventKey,
  parseBitbucketSignature,
  verifyBitbucketSignature,
} from "./bitbucket-verification";
import {
  GITLAB_EVENT_HEADER,
  GITLAB_TOKEN_HEADER,
  isTrackedGitLabEvent,
  parseGitLabEvent,
  parseGitLabToken,
  verifyGitLabToken,
} from "./gitlab-verification";

export type ScmProvider = "gitlab" | "bitbucket";
export type NormalizedPrAction = "opened" | "synchronize" | "reopened" | "closed";

export interface NormalizedScmPrEvent {
  provider: ScmProvider;
  action: NormalizedPrAction;
  prNumber: number;
  title: string;
  repositorySlug: string;
  headSha: string;
  sourceBranch: string;
  baseBranch: string;
  author: string;
  url?: string;
}

export type VerifyAndNormalizeResult =
  | {
      status: "accepted";
      event: NormalizedScmPrEvent;
    }
  | {
      status: "ignored";
      reason: string;
    }
  | {
      status: "unauthorized" | "invalid_payload";
      reason: string;
    };

export interface VerifyScmWebhookInput {
  provider: ScmProvider;
  headers: Headers | Record<string, string | null | undefined>;
  rawBody: string;
  secret: string;
}

function readHeader(
  headers: Headers | Record<string, string | null | undefined>,
  name: string,
): string | null {
  if (typeof (headers as Headers).get === "function") {
    return (headers as Headers).get(name);
  }
  const record = headers as Record<string, string | null | undefined>;
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(record)) {
    if (key.toLowerCase() === target) {
      return value ?? null;
    }
  }
  return null;
}

function mapGitLabAction(rawAction: unknown): NormalizedPrAction | null {
  const normalized = String(rawAction ?? "")
    .trim()
    .toLowerCase();
  switch (normalized) {
    case "open":
    case "opened":
      return "opened";
    case "update":
    case "synchronize":
      return "synchronize";
    case "reopen":
    case "reopened":
      return "reopened";
    case "close":
    case "closed":
    case "merge":
    case "merged":
      return "closed";
    default:
      return null;
  }
}

export function normalizeGitLabPrEvent(
  payload: Record<string, unknown>,
): NormalizedScmPrEvent | null {
  const attrs = payload.object_attributes as Record<string, unknown> | undefined;
  const project = payload.project as Record<string, unknown> | undefined;
  const user = payload.user as Record<string, unknown> | undefined;
  if (!attrs || !project) return null;

  const action = mapGitLabAction(attrs.action);
  if (!action) return null;

  const lastCommit = attrs.last_commit as Record<string, unknown> | undefined;
  const prNumber = Number(attrs.iid ?? attrs.id);
  const repositorySlug = String(project.path_with_namespace ?? project.name ?? "").trim();
  const headSha = String(lastCommit?.id ?? attrs.head_sha ?? "").trim();
  const sourceBranch = String(attrs.source_branch ?? "").trim();
  const baseBranch = String(attrs.target_branch ?? "").trim();

  if (!Number.isFinite(prNumber) || prNumber <= 0 || !repositorySlug || !headSha) {
    return null;
  }

  return {
    provider: "gitlab",
    action,
    prNumber,
    title: String(attrs.title ?? `MR !${prNumber}`),
    repositorySlug,
    headSha,
    sourceBranch,
    baseBranch,
    author: String(user?.username ?? user?.name ?? "unknown"),
    url: typeof attrs.url === "string" ? attrs.url : undefined,
  };
}

export function normalizeBitbucketPrEvent(
  eventKey: string,
  payload: Record<string, unknown>,
): NormalizedScmPrEvent | null {
  const pr = payload.pullrequest as Record<string, unknown> | undefined;
  const repository = payload.repository as Record<string, unknown> | undefined;
  const actor = payload.actor as Record<string, unknown> | undefined;
  if (!pr || !repository) return null;

  let action: NormalizedPrAction | null = null;
  if (eventKey === "pullrequest:created") action = "opened";
  else if (eventKey === "pullrequest:updated") action = "synchronize";
  else if (eventKey === "pullrequest:fulfilled" || eventKey === "pullrequest:rejected") {
    action = "closed";
  }
  if (!action) return null;

  const source = pr.source as Record<string, unknown> | undefined;
  const destination = pr.destination as Record<string, unknown> | undefined;
  const sourceCommit = source?.commit as Record<string, unknown> | undefined;
  const sourceBranchObj = source?.branch as Record<string, unknown> | undefined;
  const destBranchObj = destination?.branch as Record<string, unknown> | undefined;
  const links = pr.links as Record<string, { href?: string }> | undefined;

  const prNumber = Number(pr.id);
  const repositorySlug = String(repository.full_name ?? repository.name ?? "").trim();
  const headSha = String(sourceCommit?.hash ?? "").trim();
  const sourceBranch = String(sourceBranchObj?.name ?? "").trim();
  const baseBranch = String(destBranchObj?.name ?? "").trim();

  if (!Number.isFinite(prNumber) || prNumber <= 0 || !repositorySlug || !headSha) {
    return null;
  }

  return {
    provider: "bitbucket",
    action,
    prNumber,
    title: String(pr.title ?? `PR #${prNumber}`),
    repositorySlug,
    headSha,
    sourceBranch,
    baseBranch,
    author: String(actor?.nickname ?? actor?.display_name ?? "unknown"),
    url: links?.html?.href,
  };
}

/**
 * Verifies GitLab token or Bitbucket HMAC signature in constant time before
 * parsing JSON and normalizing opened/synchronized MR/PR payloads.
 */
export function verifyAndNormalizeScmPrWebhook(
  input: VerifyScmWebhookInput,
): VerifyAndNormalizeResult {
  if (input.provider === "gitlab") {
    const token = parseGitLabToken(readHeader(input.headers, GITLAB_TOKEN_HEADER));
    if (!token || !verifyGitLabToken(token, input.secret)) {
      return { status: "unauthorized", reason: "Invalid or missing GitLab webhook token" };
    }

    const event = parseGitLabEvent(readHeader(input.headers, GITLAB_EVENT_HEADER));
    if (!event || !isTrackedGitLabEvent(event) || event !== "Merge Request Hook") {
      return { status: "ignored", reason: `Unsupported GitLab event: ${event ?? "missing"}` };
    }

    let payload: Record<string, unknown>;
    try {
      payload = JSON.parse(input.rawBody) as Record<string, unknown>;
    } catch {
      return { status: "invalid_payload", reason: "Invalid JSON payload" };
    }

    const normalized = normalizeGitLabPrEvent(payload);
    if (!normalized || (normalized.action !== "opened" && normalized.action !== "synchronize")) {
      return {
        status: "ignored",
        reason: `Unsupported or non-scannable GitLab MR action`,
      };
    }

    return { status: "accepted", event: normalized };
  }

  const signature = parseBitbucketSignature(readHeader(input.headers, BITBUCKET_SIGNATURE_HEADER));
  if (!signature || !verifyBitbucketSignature(signature, input.secret, input.rawBody)) {
    return { status: "unauthorized", reason: "Invalid or missing Bitbucket HMAC signature" };
  }

  const eventKey = parseBitbucketEventKey(readHeader(input.headers, BITBUCKET_EVENT_HEADER));
  if (!eventKey || !isTrackedBitbucketEvent(eventKey)) {
    return { status: "ignored", reason: `Unsupported Bitbucket event: ${eventKey ?? "missing"}` };
  }

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(input.rawBody) as Record<string, unknown>;
  } catch {
    return { status: "invalid_payload", reason: "Invalid JSON payload" };
  }

  const normalized = normalizeBitbucketPrEvent(eventKey, payload);
  if (!normalized || (normalized.action !== "opened" && normalized.action !== "synchronize")) {
    return {
      status: "ignored",
      reason: `Unsupported or non-scannable Bitbucket PR event: ${eventKey}`,
    };
  }

  return { status: "accepted", event: normalized };
}
