import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { Users, ShieldCheck, UserCheck, Eye } from "lucide-react";
import { getInstallationMembers } from "@/lib/actions/members";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import MembersClient from "./members-client";
import { getTranslations } from "@/lib/i18n/server";

export const metadata = {
  title: "Team Members | SecureFlow",
  description: "Manage roles and access permissions for members across your installation.",
};

export default async function MembersPage() {
  const session = await auth();

  if (!session?.user?.id) {
    redirect("/api/auth/signin");
    return null;
  }

  const [members, t, effectiveActor] = await Promise.all([
    getInstallationMembers(),
    getTranslations("members"),
    resolveUserWithOrgRole(session.user),
  ]);
  const canManage = can(effectiveActor, null, "members:manage");
  const currentUserId = session.user.id;

  const totalMembers = members.length;
  const ownerCount = members.filter((m) => m.role === "OWNER").length;
  const adminCount = members.filter((m) => m.role === "ADMIN").length;
  const viewerCount = members.filter((m) => m.role === "VIEWER").length;

  return (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-2">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-end gap-4">
        <div>
          <h1 className="font-headline text-3xl font-bold tracking-tight mb-2">{t("title")}</h1>
          <p className="text-muted-foreground text-sm">{t("subtitle")}</p>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-foreground/[0.03] rounded-xl border border-foreground/10 p-4 flex items-center gap-4">
          <div className="w-10 h-10 rounded-lg bg-primary/10 flex items-center justify-center text-primary">
            <Users className="w-5 h-5" />
          </div>
          <div>
            <div className="text-[10px] font-bold text-muted-foreground uppercase tracking-widest">
              {t("totalMembers")}
            </div>
            <div className="text-xl font-bold">{totalMembers}</div>
          </div>
        </div>

        <div className="bg-foreground/[0.03] rounded-xl border border-foreground/10 p-4 flex items-center gap-4">
          <div className="w-10 h-10 rounded-lg bg-red-500/10 flex items-center justify-center text-red-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="text-[10px] font-bold text-muted-foreground uppercase tracking-widest">
              Owners
            </div>
            <div className="text-xl font-bold">{ownerCount}</div>
          </div>
        </div>

        <div className="bg-foreground/[0.03] rounded-xl border border-foreground/10 p-4 flex items-center gap-4">
          <div className="w-10 h-10 rounded-lg bg-amber-500/10 flex items-center justify-center text-amber-400">
            <UserCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="text-[10px] font-bold text-muted-foreground uppercase tracking-widest">
              Admins
            </div>
            <div className="text-xl font-bold">{adminCount}</div>
          </div>
        </div>

        <div className="bg-foreground/[0.03] rounded-xl border border-foreground/10 p-4 flex items-center gap-4">
          <div className="w-10 h-10 rounded-lg bg-blue-500/10 flex items-center justify-center text-blue-400">
            <Eye className="w-5 h-5" />
          </div>
          <div>
            <div className="text-[10px] font-bold text-muted-foreground uppercase tracking-widest">
              {t("viewers")}
            </div>
            <div className="text-xl font-bold">{viewerCount}</div>
          </div>
        </div>
      </div>

      <MembersClient members={members} canManage={canManage} currentUserId={currentUserId} />
    </div>
  );
}
