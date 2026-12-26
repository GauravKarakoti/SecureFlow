import Link from "next/link";
import { redirect } from "next/navigation";
import { UserCheck, ArrowRight } from "lucide-react";
import { auth } from "@/auth";
import FindingsClient from "@/app/dashboard/findings/findings-client";
import { getUserFindingFilters, getUserFindings } from "@/lib/actions/findings";
import { getSavedViews } from "@/lib/actions/saved-views";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { buildMyFindingsQuery } from "@/lib/findings/query";
import { buildSbomReport } from "@/lib/sbom/findings-report";
import { listDismissalApprovalRequests } from "@/lib/triage/approval-workflow";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

export const dynamic = "force-dynamic";

/**
 * My Findings (#3204).
 *
 * Dedicated view listing OPEN security findings assigned to the currently
 * authenticated user, ordered by severity (CRITICAL -> INFO).
 */
export default async function MyFindingsPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const session = await auth();

  if (!session?.user?.id) {
    redirect("/api/auth/signin");
  }

  const params = await searchParams;
  const query = buildMyFindingsQuery(params);
  const effectiveUser = await resolveUserWithOrgRole(session.user);

  const [result, filterOptions, savedViews, dismissalApprovals] = await Promise.all([
    getUserFindings(query),
    getUserFindingFilters(),
    getSavedViews(),
    listDismissalApprovalRequests(
      { id: session.user.id, ...effectiveUser },
      { state: "PENDING" },
    ).catch(() => ({ requests: [], policy: { enabled: false } })),
  ]);

  const sbomReport = buildSbomReport(result.findings);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-white/10 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2.5">
            <UserCheck className="w-6 h-6 text-primary" aria-hidden="true" />
            <h1 className="font-headline text-2xl sm:text-3xl font-bold tracking-tight">
              My Findings
            </h1>
            <Badge
              variant="outline"
              className="font-mono text-xs border-primary/30 bg-primary/10 text-primary"
              data-testid="my-findings-count"
            >
              {result.total} open
            </Badge>
          </div>
          <p className="text-sm text-muted-foreground">
            Open security findings assigned to you across your installation, prioritized by
            severity.
          </p>
        </div>

        <Button asChild variant="outline" size="sm" className="gap-1.5 shrink-0">
          <Link href="/dashboard/findings">
            <span>All Findings</span>
            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
          </Link>
        </Button>
      </div>

      <FindingsClient
        findings={result.findings}
        stats={result.stats}
        filterOptions={filterOptions}
        page={result.page}
        pageSize={result.pageSize}
        total={result.total}
        totalIsApproximate={result.totalIsApproximate}
        totalPages={result.totalPages}
        nextCursor={result.nextCursor}
        prevCursor={result.prevCursor}
        hasNextPage={result.hasNextPage}
        hasPreviousPage={result.hasPreviousPage}
        sbomReport={sbomReport}
        savedViews={savedViews}
        userId={session.user.id}
        initialDismissalApprovals={dismissalApprovals.requests}
        dismissalApprovalPolicyEnabled={dismissalApprovals.policy.enabled}
      />
    </div>
  );
}
