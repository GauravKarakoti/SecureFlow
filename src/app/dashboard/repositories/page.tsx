import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { fetchRepositoryHealthData } from "@/lib/repositories/health-service";
import { listRepositoryGroupsWithStats } from "@/lib/repositories/groups";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { can } from "@/lib/auth/permissions";
import RepositoriesClient from "./repositories-client";

export const dynamic = "force-dynamic";

export const metadata = {
  title: "Repository Health Overview | SecureFlow",
  description:
    "Comparative security health benchmarks, open finding distributions, and 8-week trends.",
};

export default async function RepositoriesPage() {
  const session = await auth();

  if (!session?.user?.id) {
    redirect("/api/auth/signin");
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  const canManageGroups = can(effectiveUser, null, "settings:edit");

  const [data, groupsData] = await Promise.all([
    fetchRepositoryHealthData(session.user.id),
    listRepositoryGroupsWithStats(session.user.id),
  ]);

  return (
    <RepositoriesClient
      initialData={data}
      initialGroupsData={groupsData}
      canManageGroups={canManageGroups}
    />
  );
}
