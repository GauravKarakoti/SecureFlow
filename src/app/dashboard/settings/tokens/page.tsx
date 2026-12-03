import Link from "next/link";
import { redirect } from "next/navigation";
import { ArrowLeft } from "lucide-react";
import { auth } from "@/auth";
import { getApiTokens } from "@/lib/actions/settings";
import ApiTokensCard from "@/components/settings/api-tokens-card";
import { Button } from "@/components/ui/button";

export const dynamic = "force-dynamic";

export default async function SettingsApiTokensPage() {
  const session = await auth();
  if (!session?.user?.id) {
    redirect("/api/auth/signin");
  }

  const initialTokens = await getApiTokens();

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <span className="text-sm font-medium uppercase tracking-widest text-primary">
            Settings &middot; CLI &amp; Automation
          </span>
          <h1 className="mt-1 font-headline text-3xl font-extrabold tracking-tight">API Tokens</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Create named, scoped personal API tokens with optional expiration and immediate
            revocation for the SecureFlow CLI.
          </p>
        </div>

        <Button asChild variant="outline" size="sm" className="gap-1.5">
          <Link href="/dashboard/settings">
            <ArrowLeft className="w-4 h-4" />
            Back to Settings
          </Link>
        </Button>
      </div>

      <ApiTokensCard initialTokens={initialTokens} />
    </div>
  );
}
