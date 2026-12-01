import { notFound, redirect } from "next/navigation";
import { auth } from "@/auth";
import { fetchRepositoryDetailData } from "@/lib/repositories/health-service";
import RepositoryDetailClient from "./repository-detail-client";

export const dynamic = "force-dynamic";

export default async function RepositoryDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const session = await auth();
  if (!session?.user?.id) {
    redirect("/api/auth/signin");
  }

  const { id } = await params;
  const repo = await fetchRepositoryDetailData(session.user.id, id);

  if (!repo) {
    notFound();
  }

  return <RepositoryDetailClient repository={repo} />;
}
