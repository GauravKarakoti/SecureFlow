import { Button } from "@/components/ui/button";
import { Building2, GitBranch, Shield } from "lucide-react";
import Image from "next/image";
import Link from "next/link";
import { ThemeToggle } from "@/components/theme-toggle";
import { LanguageSwitcher } from "@/components/language-switcher";
import { getTranslations } from "@/lib/i18n/server";
import { getPublicSsoAvailability } from "@/lib/auth/sso";
import { handleGithubSignIn } from "./actions";

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<{ callbackUrl?: string; reason?: string }>;
}) {
  // Await the searchParams to extract the callbackUrl and optional sign-out reason
  const [{ callbackUrl, reason }, t, sso] = await Promise.all([
    searchParams,
    getTranslations("login"),
    getPublicSsoAvailability("default"),
  ]);

  return (
    <div className="min-h-screen bg-background flex flex-col items-center justify-center relative overflow-hidden px-4">
      <div className="absolute top-6 right-6 z-20 flex items-center gap-2">
        <LanguageSwitcher compact />
        <ThemeToggle />
      </div>
      {/* Background Gradients to match landing page */}
      <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-full max-w-3xl h-[600px] bg-[radial-gradient(circle_at_center,rgba(146,123,255,0.15)_0%,transparent_60%)] pointer-events-none" />

      <main className="w-full max-w-md p-8 rounded-2xl glass-card border border-white/10 shadow-2xl relative z-10 flex flex-col items-center">
        <div className="w-14 h-14 rounded-xl flex items-center justify-center glow-primary mb-6 bg-primary">
          <Image
            src="/logo.png"
            alt="SecureFlow Logo"
            width={64}
            height={64}
            className="object-contain rounded-md"
          />
        </div>

        <h1 className="font-headline text-3xl font-bold mb-2 tracking-tight">{t("title")}</h1>
        <p className="text-muted-foreground text-center mb-8">{t("subtitle")}</p>

        {reason === "idle" && (
          <div
            role="status"
            className="w-full mb-6 rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-200 text-center"
          >
            Your session ended due to inactivity. Sign in again to continue.
          </div>
        )}

        {sso.enabled && (
          <div className="w-full mb-4 space-y-3">
            <Button
              asChild
              size="lg"
              className="w-full bg-primary text-primary-foreground hover:bg-primary/90 glow-primary font-semibold h-12 text-md"
            >
              <a
                href={`/api/auth/sso/login?callbackUrl=${encodeURIComponent(callbackUrl || "/dashboard")}`}
              >
                <Building2 className="w-5 h-5 mr-2" />
                Continue with {sso.displayName} (SSO)
              </a>
            </Button>
            {sso.allowGithubFallback && (
              <div className="relative flex items-center py-1">
                <div className="flex-grow border-t border-white/10" />
                <span className="mx-3 text-xs uppercase text-muted-foreground">or fallback</span>
                <div className="flex-grow border-t border-white/10" />
              </div>
            )}
          </div>
        )}

        {/* Server Action Form to trigger Auth.js SignIn (always available unless SSO explicitly disables fallback) */}
        {(!sso.enabled || sso.allowGithubFallback) && (
          <form className="w-full" action={handleGithubSignIn}>
            <input type="hidden" name="callbackUrl" value={callbackUrl || ""} />
            <Button
              type="submit"
              size="lg"
              variant={sso.enabled ? "outline" : "default"}
              className={
                sso.enabled
                  ? "w-full font-semibold h-12 text-md"
                  : "w-full bg-primary text-primary-foreground hover:bg-primary/90 glow-primary font-semibold h-12 text-md"
              }
            >
              <GitBranch className="w-5 h-5 mr-2" />
              {t("continueWithGithub")}
            </Button>
          </form>
        )}

        <div className="mt-8 pt-6 border-t border-white/10 w-full flex flex-col items-center gap-4">
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Shield className="w-4 h-4 text-green-400" />
            {t("oauthNote")}
          </div>
          <Link
            href="/"
            className="text-sm text-muted-foreground hover:text-foreground transition-colors"
          >
            {t("backToHome")}
          </Link>
        </div>
      </main>
    </div>
  );
}
