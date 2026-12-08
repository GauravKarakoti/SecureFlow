import type { Metadata } from "next";
import { notFound, redirect } from "next/navigation";
import { auth } from "@/auth";
import { fetchRepositoryOverview } from "@/lib/repositories/detail-service";
import RepositoryDetailClient from "./repository-detail-client";

export const dynamic = "force-dynamic";

export async function generateMetadata({
  params,
}: {
  params: Promise<{ id: string }>;
}): Promise<Metadata> {
  const session = await auth();
  if (!session?.user?.id) {
    return { title: "Repository Overview | SecureFlow" };
  }
  const { id } = await params;
  const overview = await fetchRepositoryOverview(session.user.id, id);
  return {
    title: overview ? `${overview.repository.fullName} | SecureFlow` : "Repository | SecureFlow",
  };
}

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
  const overview = await fetchRepositoryOverview(session.user.id, id);

  if (!overview) {
    notFound();
  }

  return <RepositoryDetailClient overview={overview} />;
}
