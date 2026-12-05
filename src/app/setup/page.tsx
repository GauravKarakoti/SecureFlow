import { redirect } from "next/navigation";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { createGitHubAppClient, getGitHubWebUrl } from "@/lib/github/app-auth";
import { getLastWebhookForInstallation, verifySetupEnvironment } from "@/lib/github/setup-check";
import SetupDiagnosticsClient from "@/components/setup/setup-diagnostics";

export const dynamic = "force-dynamic";

export const metadata = {
  title: "GitHub App Setup & Diagnostics · SecureFlow",
  description:
    "Verify GitHub App permissions, webhook event subscriptions, environment configuration, and webhook deliveries.",
};

export default async function GitHubSetupPage({
  searchParams,
}: {
  searchParams: Promise<{ installation_id?: string; setup_action?: string }>;
}) {
  const { installation_id } = await searchParams;

  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) {
    const callback = installation_id
      ? encodeURIComponent(`/setup?installation_id=${installation_id}`)
      : encodeURIComponent("/setup");
    redirect(`/login?callbackUrl=${callback}`);
  }

  // Post-install callback from GitHub App: register repos and redirect to dashboard
  if (installation_id) {
    if (process.env.NEXT_PUBLIC_MOCK_DB === "true") {
      await prisma.repository.upsert({
        where: { githubId: BigInt(123456) },
        update: {
          isActive: true,
          userId: userId,
        },
        create: {
          githubId: BigInt(123456),
          fullName: "mock-owner/mock-repo",
          owner: "mock-owner",
          userId: userId,
        },
      });
      redirect("/dashboard");
    }

    const appClient = createGitHubAppClient();
    const octokit = await appClient.getInstallationOctokit(Number(installation_id));

    const repositories = await octokit.paginate(
      octokit.rest.apps.listReposAccessibleToInstallation,
      {
        per_page: 100,
      },
    );

    const repoPromises = repositories.map((repo: any) => {
      return prisma.repository.upsert({
        where: { githubId: repo.id },
        update: {
          isActive: true,
          userId: userId,
        },
        create: {
          githubId: repo.id,
          fullName: repo.full_name,
          owner: repo.owner.login,
          userId: userId,
        },
      });
    });

    await Promise.all(repoPromises);
    redirect("/dashboard");
  }

  // Interactive Setup & Diagnostics panel (/setup)
  const initialEnvVars = verifySetupEnvironment();

  let repoFullNames: string[] = [];
  try {
    if (prisma.repository?.findMany) {
      const repos = await prisma.repository.findMany({
        where: { userId, isActive: true },
        select: { fullName: true },
      });
      if (Array.isArray(repos)) {
        repoFullNames = repos.map((r: { fullName: string }) => r.fullName).filter(Boolean);
      }
    }
  } catch {
    // Non-fatal
  }

  const initialLastWebhook = await getLastWebhookForInstallation({
    userId,
    repoFullNames,
  });

  let webUrl = "https://github.com";
  try {
    webUrl = getGitHubWebUrl();
  } catch {
    // Fallback to default GitHub web URL if env value is invalid
  }

  return (
    <SetupDiagnosticsClient
      initialEnvVars={initialEnvVars}
      initialLastWebhook={initialLastWebhook}
      githubAppUrl={process.env.GITHUB_APP_URL || null}
      defaultAppSettingsUrl={`${webUrl}/settings/apps`}
      defaultInstallationSettingsUrl={`${webUrl}/settings/installations`}
    />
  );
}
