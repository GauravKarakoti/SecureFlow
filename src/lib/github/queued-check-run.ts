import { createGitHubAppClient } from "@/lib/github/app-auth";
import { classifyPullRequestAction, isMergedPayload } from "@/lib/github/pull-request-facts";
import { isGitHubApiRateLimitError } from "@/lib/github/throttling";
import { postQueuedCheckRun, type ChecksClient } from "@/lib/scanner/check-run";

export const DEFAULT_WEBHOOK_CHECK_RUN_TIMEOUT_MS = 2_500;

export interface QueuedCheckRunTarget {
  installationId: number;
  owner: string;
  repo: string;
  headSha: string;
  checkRunId?: number;
}

function resolveRepoOwnerAndName(repo: Record<string, any> | undefined): {
  owner?: string;
  name?: string;
} {
  if (!repo) return {};
  const fullName = typeof repo.full_name === "string" ? repo.full_name : "";
  const [splitOwner, splitName] = fullName.includes("/") ? fullName.split("/", 2) : [];

  const owner =
    typeof repo.owner?.login === "string" && repo.owner.login.trim()
      ? repo.owner.login.trim()
      : splitOwner || undefined;
  const name =
    typeof repo.name === "string" && repo.name.trim() ? repo.name.trim() : splitName || undefined;

  return { owner, name };
}

export function extractQueuedCheckRunTarget(
  event: string | null | undefined,
  payload: Record<string, any> | null | undefined,
): QueuedCheckRunTarget | null {
  if (!event || !payload || typeof payload !== "object") return null;

  const installationId = Number(payload.installation?.id);
  if (!Number.isFinite(installationId) || installationId <= 0) return null;

  const { owner, name } = resolveRepoOwnerAndName(payload.repository);
  if (!owner || !name) return null;

  if (event === "pull_request") {
    if (classifyPullRequestAction(payload.action) !== "scan") return null;
    const pr = payload.pull_request;
    if (pr?.state === "closed" || isMergedPayload(pr)) return null;
    const headSha = pr?.head?.sha;
    if (typeof headSha !== "string" || !headSha) return null;
    return { installationId, owner, repo: name, headSha };
  }

  if (event === "merge_group") {
    if (payload.action !== "checks_requested") return null;
    const headSha = payload.merge_group?.head_sha;
    if (typeof headSha !== "string" || !headSha) return null;
    return { installationId, owner, repo: name, headSha };
  }

  if (event === "check_run" || event === "check_suite") {
    if (payload.action !== "rerequested") return null;
    const attachedPr = (
      event === "check_run" ? payload.check_run?.pull_requests : payload.check_suite?.pull_requests
    )?.[0];
    const headSha =
      attachedPr?.head?.sha ??
      (event === "check_run" ? payload.check_run?.head_sha : payload.check_suite?.head_sha);
    if (typeof headSha !== "string" || !headSha) return null;

    const existingId =
      event === "check_run" && payload.check_run?.id != null
        ? Number(payload.check_run.id)
        : undefined;

    return {
      installationId,
      owner,
      repo: name,
      headSha,
      ...(existingId && Number.isFinite(existingId) ? { checkRunId: existingId } : {}),
    };
  }

  return null;
}

export interface EnsureQueuedCheckRunOptions {
  timeoutMs?: number;
  getInstallationOctokit?: (installationId: number) => Promise<ChecksClient>;
  log?: { warn?: (msg: string, meta?: Record<string, unknown>) => void };
  traceId?: string | null;
}

/**
 * Best-effort creates (or resets) a GitHub Check Run in `queued` state immediately when a webhook
 * is accepted, bounded by a short timeout so webhook ACK latency stays fast (#2553).
 */
export async function ensureWebhookQueuedCheckRun(
  event: string | null | undefined,
  payload: Record<string, any> | null | undefined,
  options: EnsureQueuedCheckRunOptions = {},
): Promise<number | undefined> {
  const target = extractQueuedCheckRunTarget(event, payload);
  if (!target) return undefined;

  const timeoutMs = options.timeoutMs ?? DEFAULT_WEBHOOK_CHECK_RUN_TIMEOUT_MS;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const work = (async (): Promise<number | undefined> => {
    const octokit = options.getInstallationOctokit
      ? await options.getInstallationOctokit(target.installationId)
      : ((await createGitHubAppClient().getInstallationOctokit(
          target.installationId,
        )) as unknown as ChecksClient);

    if (!octokit?.rest?.checks?.create) {
      return target.checkRunId;
    }

    const res = await postQueuedCheckRun(octokit, {
      owner: target.owner,
      repo: target.repo,
      headSha: target.headSha,
      checkRunId: target.checkRunId,
      ...(options.traceId ? { traceId: options.traceId } : {}),
    });
    return res.checkRunId ?? target.checkRunId;
  })();

  const timeoutPromise = new Promise<undefined>((resolve) => {
    timer = setTimeout(() => resolve(undefined), timeoutMs);
  });

  try {
    const checkRunId = await Promise.race([work, timeoutPromise]);
    if (checkRunId === undefined) {
      options.log?.warn?.("[Webhook] Timed out waiting to create queued Check Run", {
        event,
        repository: `${target.owner}/${target.repo}`,
        timeoutMs,
      });
    }
    return checkRunId ?? target.checkRunId;
  } catch (err) {
    options.log?.warn?.(
      isGitHubApiRateLimitError(err)
        ? "[Webhook] Skipped eager queued Check Run due to GitHub API rate limit"
        : "[Webhook] Failed to create eager queued Check Run",
      {
        event,
        repository: `${target.owner}/${target.repo}`,
        error: err instanceof Error ? err.message : String(err),
      },
    );
    return target.checkRunId;
  } finally {
    if (timer) clearTimeout(timer);
  }
}
