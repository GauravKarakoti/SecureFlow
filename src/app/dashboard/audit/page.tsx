import { Card, CardContent } from "@/components/ui/card";
import { Shield, Activity } from "lucide-react";
import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { getUserAuditLogs, getUserAuditLogFilters } from "@/lib/actions/audit";
import {
  CURSOR_PAGE_SIZE_OPTIONS,
  parseCursorDirection,
  type CursorDirection,
} from "@/lib/pagination/cursor";
import AuditLogTable, { type AuditLogInitialFilters } from "./audit-log-table";
import { getTranslations } from "@/lib/i18n/server";

function firstParam(value: string | string[] | undefined): string | undefined {
  if (typeof value === "string") return value;
  if (Array.isArray(value) && value.length > 0) return value[0];
  return undefined;
}

function parseValidDate(raw: string | undefined, endOfDay: boolean): Date | undefined {
  if (!raw) return undefined;
  const parsed = new Date(endOfDay ? `${raw}T23:59:59.999` : `${raw}T00:00:00`);
  return Number.isNaN(parsed.getTime()) ? undefined : parsed;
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

  let queryOptions: {
    action?: string;
    decision?: string;
    search?: string;
    mergedCriticalOnly?: boolean;
    startDate?: Date;
    endDate?: Date;
    sort?: "newest" | "oldest";
    cursor?: string;
    cursorDir?: CursorDirection;
    limit?: number;
    page?: number;
    pageSize?: number;
  };
  let initialFilters: AuditLogInitialFilters | undefined;

  if (!resolvedParams) {
    queryOptions = { page: 1, pageSize: 10 };
  } else {
    const q = firstParam(resolvedParams.q)?.trim() ?? "";
    const action = firstParam(resolvedParams.action)?.trim() ?? "";
    const decision = firstParam(resolvedParams.decision)?.trim() ?? "";
    const from = firstParam(resolvedParams.from)?.trim() ?? "";
    const to = firstParam(resolvedParams.to)?.trim() ?? "";
    const armoriqRaw = firstParam(resolvedParams.armoriq);
    const armoriqOnly = armoriqRaw === "1" || armoriqRaw === "true";
    const mergedCriticalRaw = firstParam(resolvedParams.mergedCritical);
    const mergedCriticalOnly = mergedCriticalRaw === "1" || mergedCriticalRaw === "true";
    const sort: "newest" | "oldest" =
      firstParam(resolvedParams.sort) === "oldest" ? "oldest" : "newest";
    const rawPageSize = Number(
      firstParam(resolvedParams.pageSize) ?? firstParam(resolvedParams.limit),
    );
    const pageSize = (CURSOR_PAGE_SIZE_OPTIONS as readonly number[]).includes(rawPageSize)
      ? rawPageSize
      : 25;
    const cursor = firstParam(resolvedParams.cursor)?.trim() || undefined;
    const cursorDir = cursor ? parseCursorDirection(firstParam(resolvedParams.dir)) : undefined;

    queryOptions = {
      action: action || undefined,
      decision: decision || undefined,
      search: q || undefined,
      ...(mergedCriticalOnly ? { mergedCriticalOnly: true } : {}),
      startDate: parseValidDate(from || undefined, false),
      endDate: parseValidDate(to || undefined, true),
      sort,
      cursor,
      cursorDir,
      limit: pageSize,
      pageSize,
    };

    initialFilters = {
      search: q,
      action: action || "ALL",
      decision: decision || "ALL",
      dateFrom: from,
      dateTo: to,
      armoriqOnly,
      mergedCriticalOnly,
      sort,
      pageSize,
      cursor,
      cursorDir,
    };
  }

  // eslint-disable-next-line react-hooks/purity -- server component, computing "24h ago" cutoff for a DB query, not a client render value
  const yesterday = new Date(Date.now() - 24 * 60 * 60 * 1000);

  const [t, [initialResult, filters, activeReposCount, actions24hCount]] = await Promise.all([
    getTranslations("audit"),
    Promise.all([
      getUserAuditLogs(queryOptions),
      getUserAuditLogFilters(),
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
            decisions={filters.decisions}
            ownName={ownName}
            initialFilters={initialFilters}
          />
        </CardContent>
      </Card>
    </div>
  );
}
