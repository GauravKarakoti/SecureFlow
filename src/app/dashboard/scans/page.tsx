import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { listScanHistoryForUser } from "@/lib/scans/history";
import ScanHistoryClient from "./scan-history-client";

export const dynamic = "force-dynamic";

export default async function ScanHistoryPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const session = await auth();
  if (!session?.user?.id) {
    redirect("/api/auth/signin");
  }

  const params = await searchParams;
  const repositoryId = typeof params.repositoryId === "string" ? params.repositoryId : null;
  const status = typeof params.status === "string" ? params.status : null;
  const pageRaw = typeof params.page === "string" ? Number(params.page) : 1;
  const page = Number.isFinite(pageRaw) && pageRaw > 0 ? Math.floor(pageRaw) : 1;

  const data = await listScanHistoryForUser({
    userId: session.user.id,
    repositoryId,
    status,
    page,
    pageSize: 25,
  });

  return (
    <ScanHistoryClient
      items={data.items}
      total={data.total}
      page={data.page}
      pageSize={data.pageSize}
      totalPages={data.totalPages}
      repositories={data.repositories}
      selectedRepositoryId={repositoryId}
      selectedStatus={status}
    />
  );
}
