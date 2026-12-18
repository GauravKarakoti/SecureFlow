import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Terminal } from "lucide-react";
import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { revalidatePath } from "next/cache";
import { ArmorIQService } from "@/lib/armor/iq";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { PolicyCard } from "./policy-card"; // <-- Import the new Client Component
import { TestPolicyPanel } from "./test-policy-panel";
import { PolicyExportImport } from "./policy-export-import";
import { PolicyCreateModal } from "./policy-create-modal";
import { PolicyEffectivenessCard } from "./policy-effectiveness-card";
import { deletePolicy, overridePolicySeverity, resetPolicySeverity, togglePolicy } from "./actions";
import { getTranslations } from "@/lib/i18n/server";
import { BUILT_IN_POLICIES, isBuiltInPolicyName } from "@/lib/policies/built-in";
import { resolveEffectivePolicySeverity } from "@/lib/policies/severity-override";

export const dynamic = "force-dynamic";

// --- Page Component ---
export default async function PoliciesPage() {
  const [session, t] = await Promise.all([auth(), getTranslations("policies")]);

  if (!session?.user?.id || !session?.user?.email) {
    redirect("/api/auth/signin");
  }

  const userId = session.user.id;
  const userEmail = session.user.email;
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  const canTogglePolicies = can(effectiveUser, null, "policies:toggle");
  const canEditPolicies = can(effectiveUser, null, "policies:edit");

  const templates = await prisma.policyTemplate.findMany({
    orderBy: { createdAt: "desc" },
  });

  const userToggles = await prisma.userPolicyToggle.findMany({
    where: { userId },
  });

  const toggleMap = new Map<string, any>(userToggles.map((t: any) => [t.policyTemplateId, t]));

  const policiesToRender = templates.map((template: any) => {
    const toggle = toggleMap.get(template.id);
    const isActive = toggle ? toggle.isActive : template.isDefault;
    const severityOverride = toggle?.severityOverride ?? null;
    const effectiveSeverity = resolveEffectivePolicySeverity(template.severity, severityOverride);

    return {
      ...template,
      isActive,
      severity: effectiveSeverity,
      defaultSeverity: template.severity,
      severityOverride,
    };
  });

  // ArmorIQ cloud client is optional: when ARMORIQ_API_KEY is unset, getClient()
  // returns null and we still render the (locally-compiled) programmatic policy.
  const armoriqClient = ArmorIQService.getClient();
  const userScope = armoriqClient?.forUser(userEmail);
  void userScope; // reserved for upcoming per-user intent-token enforcement
  const armoriqConfigured = ArmorIQService.isConfigured();
  const activePolicies = policiesToRender.filter((p: any) => p.isActive);
  const compiledPolicy = ArmorIQService.compileToArmorIQPolicy(activePolicies);

  return (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-2">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-end gap-4">
        <div>
          <h1 className="font-headline text-3xl font-bold tracking-tight mb-2">{t("title")}</h1>
          <p className="text-muted-foreground">
            {t("description")}{" "}
            <a
              href="https://secureflow-docs.netlify.app/rules"
              target="_blank"
              rel="noopener noreferrer"
              className="underline hover:text-foreground transition-colors"
            >
              Rules Reference
            </a>
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
          <PolicyCreateModal canCreate={canEditPolicies} />
          <PolicyExportImport canImport={canEditPolicies} />
        </div>
      </div>

      <Card className="glass-card bg-primary/5 border-primary/20 min-w-0 overflow-hidden">
        <CardHeader className="pb-3">
          <div className="flex items-center gap-2">
            <Terminal className="w-5 h-5 text-primary shrink-0" aria-hidden="true" />
            <CardTitle className="text-lg">{t("programmaticTitle")}</CardTitle>
          </div>
          <CardDescription>
            {t("programmaticDesc")}{" "}
            <strong className="text-foreground break-all">{userEmail}</strong>.
            {!armoriqConfigured && (
              <span className="mt-1 block text-xs text-amber-800 dark:text-amber-400">
                ArmorIQ cloud enforcement is inactive — set <code>ARMORIQ_API_KEY</code> (from{" "}
                <a
                  href="https://dev.armoriq.ai"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="underline"
                >
                  dev.armoriq.ai
                </a>
                ) to bind this policy to live intent tokens.
              </span>
            )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <pre className="text-xs p-4 bg-muted text-foreground rounded-lg border border-border overflow-x-auto">
            {JSON.stringify(compiledPolicy, null, 2)}
          </pre>
        </CardContent>
      </Card>

      {/* Test Policy Playground Panel */}
      <TestPolicyPanel
        policies={(() => {
          const seenNames = new Set(
            templates.map((t: any) =>
              String(t.name || "")
                .trim()
                .toLowerCase(),
            ),
          );
          const dbPolicies = templates.map((t: any) => ({
            id: t.id,
            name: t.name,
            description: t.description,
            isBuiltIn: Boolean(t.isDefault),
          }));
          const builtInExtras = BUILT_IN_POLICIES.filter(
            (b) => !seenNames.has(b.name.trim().toLowerCase()),
          ).map((b) => ({
            id: `built-in:${b.id}`,
            name: b.name,
            description: b.description,
            isBuiltIn: true,
          }));
          return [...dbPolicies, ...builtInExtras];
        })()}
        canTest={canEditPolicies}
      />

      {/* Policy Effectiveness & Dismissal Analytics Report (#2019) */}
      <PolicyEffectivenessCard />

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
        {policiesToRender.length === 0 && (
          <div className="col-span-full text-center text-muted-foreground p-8 border border-dashed border-white/10 rounded-xl">
            {t("noTemplates")}
          </div>
        )}

        {policiesToRender.map((policy: any) => {
          const rulesMeta = (policy.rules as any) || {};
          const conditions = Array.isArray(rulesMeta) ? rulesMeta : rulesMeta.conditions || [];

          return (
            <PolicyCard
              key={policy.id}
              id={policy.id}
              title={policy.name}
              description={policy.description}
              isActive={policy.isActive}
              severity={policy.severity}
              defaultSeverity={policy.defaultSeverity}
              severityOverride={policy.severityOverride}
              action={policy.action}
              rules={conditions}
              helpUrl={policy.helpUrl}
              guidance={policy.guidance}
              canToggle={canTogglePolicies}
              canEdit={canEditPolicies}
              isBuiltIn={isBuiltInPolicyName(policy.name)}
              toggleAction={togglePolicy} // <-- Pass the Server Action here
              deleteAction={deletePolicy}
              overrideSeverityAction={overridePolicySeverity}
              resetSeverityAction={resetPolicySeverity}
            />
          );
        })}
      </div>
    </div>
  );
}
