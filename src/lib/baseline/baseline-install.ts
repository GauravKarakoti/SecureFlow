import { App } from "octokit";
import prisma from "@/lib/prisma";
import { getGitHubAppCredentials } from "@/lib/github/app-auth";
import { addWebhookJob, type WebhookJobData } from "@/lib/queue/webhookQueue";
import { executeBaselineScan, type BaselineScanResult } from "@/lib/baseline/baseline-scanner";

export interface InstallRepositoryRef {
  id: number | string;
  full_name: string;
  default_branch?: string;
}

export interface QueueBaselineForRepositoriesInput {
  repositories: InstallRepositoryRef[];
  installationId: number | string;
  correlationId?: string;
  deliveryId?: string | null;
  enqueueJob?: (
    data: WebhookJobData,
    opts?: { jobId?: string; replaceFailed?: boolean },
  ) => Promise<void>;
  log?: {
    info: (msg: string, meta?: Record<string, unknown>) => void;
    warn: (msg: string, meta?: Record<string, unknown>) => void;
  };
}

export interface QueueBaselineForRepositoriesResult {
  queued: string[];
  failed: Array<{ repositoryFullName: string; error: string }>;
}

/**
 * Queues asynchronous default-branch baseline scans when repositories are connected
 * via `installation` or `installation_repositories` webhooks (#2404).
 */
export async function queueBaselineScansForRepositories(
  input: QueueBaselineForRepositoriesInput,
): Promise<QueueBaselineForRepositoriesResult> {
  const enqueue = input.enqueueJob ?? addWebhookJob;
  const queued: string[] = [];
  const failed: Array<{ repositoryFullName: string; error: string }> = [];

  for (const repo of input.repositories) {
    if (!repo?.id || !repo?.full_name) continue;
    const deliveryKey = input.deliveryId || "install";
    try {
      await enqueue(
        {
          event: "baseline_scan",
          deliveryId: `baseline:${repo.id}:${deliveryKey}`,
          correlationId: input.correlationId,
          payload: {
            installation: { id: input.installationId },
            repository: {
              id: repo.id,
              full_name: repo.full_name,
              ...(typeof repo.default_branch === "string" && repo.default_branch
                ? { default_branch: repo.default_branch }
                : {}),
            },
          },
        },
        {
          jobId: `baseline-${repo.id}-${deliveryKey}`,
          replaceFailed: true,
        },
      );
      queued.push(repo.full_name);
      input.log?.info(`Queued initial default-branch baseline scan for ${repo.full_name}`, {
        repositoryId: String(repo.id),
      });
    } catch (err: any) {
      const errorMsg = err?.message || "Failed to enqueue baseline scan";
      failed.push({ repositoryFullName: repo.full_name, error: errorMsg });
      input.log?.warn(`Failed to queue baseline scan for ${repo.full_name}: ${errorMsg}`, {
        repositoryId: String(repo.id),
      });
    }
  }

  return { queued, failed };
}

export interface ExecuteBaselineWebhookInput {
  payload: {
    installation?: { id?: number | string };
    repository?: {
      id?: number | string;
      full_name?: string;
      default_branch?: string;
    };
  };
  installationId: number | string;
  db?: typeof prisma;
  getInstallationOctokit?: (installationId: number) => Promise<any>;
  runBaselineScan?: typeof executeBaselineScan;
}

/**
 * Resolves the connected repository and installation Octokit client, then runs a
 * bounded baseline scan on its default branch without posting PR checks (#2404).
 */
export async function executeBaselineWebhookEvent(
  input: ExecuteBaselineWebhookInput,
): Promise<BaselineScanResult | null> {
  const db = input.db ?? prisma;
  const repoPayload = input.payload.repository;
  if (!repoPayload?.id && !repoPayload?.full_name) {
    return null;
  }

  const dbRepo = repoPayload.id
    ? await db.repository.findUnique({ where: { githubId: BigInt(repoPayload.id) } })
    : await db.repository.findFirst({ where: { fullName: repoPayload.full_name! } });

  if (!dbRepo || dbRepo.isActive === false) {
    return null;
  }

  let octokit: any;
  if (input.getInstallationOctokit) {
    octokit = await input.getInstallationOctokit(Number(input.installationId));
  } else {
    const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
    const appClient = new App({
      appId,
      privateKey,
      ...(customOctokit ? { Octokit: customOctokit } : {}),
    });
    octokit = await appClient.getInstallationOctokit(Number(input.installationId));
  }

  let defaultBranch =
    typeof repoPayload.default_branch === "string" && repoPayload.default_branch.trim().length > 0
      ? repoPayload.default_branch.trim()
      : undefined;

  if (!defaultBranch && octokit?.rest?.repos?.get) {
    const [owner, repoName] = dbRepo.fullName.split("/");
    if (owner && repoName) {
      try {
        const repoMeta = await octokit.rest.repos.get({ owner, repo: repoName });
        if (typeof repoMeta?.data?.default_branch === "string" && repoMeta.data.default_branch) {
          defaultBranch = repoMeta.data.default_branch;
        }
      } catch {
        // Fall back cleanly to "main" if repos.get fails
      }
    }
  }

  const runScan = input.runBaselineScan ?? executeBaselineScan;
  return runScan({
    repositoryId: dbRepo.id,
    repositoryFullName: dbRepo.fullName,
    installationId: input.installationId,
    defaultBranch: defaultBranch || "main",
    client: octokit,
    db,
    force: true,
  });
}
