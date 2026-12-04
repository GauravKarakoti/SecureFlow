import { auth } from "@/auth";
import { getInstallationSettings } from "@/lib/actions/installation-settings";
import { getAdminTokenBudgetOverview } from "@/lib/actions/token-budget";
import InstallationSettingsClient from "./settings-client";

export const metadata = {
  title: "Installation Baseline Settings · SecureFlow Admin",
  description:
    "Configure installation-wide default gate severity, confidence thresholds, token budgets, and skip rules.",
};

export default async function AdminSettingsPage() {
  await auth();
  const [settings, budgetOverview] = await Promise.all([
    getInstallationSettings("default"),
    getAdminTokenBudgetOverview().catch(() => null),
  ]);

  return (
    <InstallationSettingsClient initialSettings={settings} initialBudgetOverview={budgetOverview} />
  );
}
