import { Card, CardContent } from "@/components/ui/card";
import { Shield, Activity } from "lucide-react";
import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { getUserAuditLogs, getUserAuditLogFilters } from "@/lib/actions/audit";
import { parseAuditLogsSearchParams, type UserAuditLogQuery } from "@/lib/audit/query";
import AuditLogTable, { type AuditLogInitialFilters } from "./audit-log-table";
import { getTranslations } from "@/lib/i18n/server";

async function loadDistinctAuditActors(userId: string): Promise<string[]> {
  const groupByFn = (prisma.auditLog as unknown as { groupBy?: unknown })?.groupBy;
  if (typeof groupByFn !== "function") {
    return [];
  }
  try {
    const groups = (await prisma.auditLog.groupBy({
      by: ["actor"],
      where: { userId, actor: { not: null } },
      orderBy: { actor: "asc" },
    })) as Array<{ actor?: string | null }>;
    return groups
      .map((row) => row.actor)
      .filter((actor): actor is string => typeof actor === "string" && actor.trim().length > 0);
  } catch {
    return [];
  }
}

export default async function AuditPage({
  searchParams,
}: {
  searchParams?: Promise<Record<string, string | string[] | undefined>>;
} = {}) {
  const session = await auth();

  if (!session?.user?.id) {
    redirect("/api/auth/signin");
  }

  const userId = session.user.id;
  const resolvedParams = searchParams ? await searchParams : undefined;

  let queryOptions: UserAuditLogQuery;
  let initialFilters: AuditLogInitialFilters | undefined;

  if (!resolvedParams) {
    queryOptions = { page: 1, pageSize: 10 };
  } else {
    const parsed = parseAuditLogsSearchParams(resolvedParams);
    queryOptions = parsed.queryOptions;
    initialFilters = parsed.initialFilters;
  }

  // eslint-disable-next-line react-hooks/purity -- server component, computing "24h ago" cutoff for a DB query, not a client render value
  const yesterday = new Date(Date.now() - 24 * 60 * 60 * 1000);

  const [t, [initialResult, filters, actors, activeReposCount, actions24hCount]] =
    await Promise.all([
      getTranslations("audit"),
      Promise.all([
        getUserAuditLogs(queryOptions),
        getUserAuditLogFilters(),
        loadDistinctAuditActors(userId),
        prisma.repository.count({ where: { userId, isActive: true } }),
        prisma.auditLog.count({
          where: {
            userId,
            timestamp: { gte: yesterday },
          },
        }),
      ]),
    ]);

  // Every log returned is already scoped to this user (or is a null-userId
  // "System" event), so there's no need to look up multiple users here —
  // just resolve the signed-in user's own display name once and hand the
  // plain string to the client component (functions can't cross the
  // server/client boundary).
  const ownName = session.user.name || session.user.email || "You";

  return (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-2">
      <div className="flex justify-between items-end">
        <div>
          <h1 className="font-headline text-3xl font-bold tracking-tight mb-2">{t("title")}</h1>
          <p className="text-muted-foreground">{t("description")}</p>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-foreground/[0.03] rounded-xl border border-foreground/10 p-4 flex items-center gap-4">
          <div className="w-10 h-10 rounded-lg bg-primary/10 flex items-center justify-center text-primary">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <div className="text-[10px] font-bold text-muted-foreground uppercase tracking-widest">
              {t("monitoredRepos")}
            </div>
            <div className="text-lg font-bold">{t("activeCount", { count: activeReposCount })}</div>
          </div>
        </div>

        <div className="bg-foreground/[0.03] rounded-xl border border-foreground/10 p-4 flex items-center gap-4">
          <div className="w-10 h-10 rounded-lg bg-secondary/10 flex items-center justify-center text-secondary">
            <Activity className="w-5 h-5" />
          </div>
          <div>
            <div className="text-[10px] font-bold text-muted-foreground uppercase tracking-widest">
              {t("systemActions")}
            </div>
            <div className="text-lg font-bold">{actions24hCount.toLocaleString()}</div>
          </div>
        </div>
      </div>

      <Card className="glass-card">
        <CardContent className="p-4">
          <AuditLogTable
            initialResult={initialResult}
            actions={filters.actions}
            actors={actors}
            decisions={filters.decisions}
            ownName={ownName}
            initialFilters={initialFilters}
          />
        </CardContent>
      </Card>
    </div>
  );
}
