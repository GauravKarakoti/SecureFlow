import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { CodenameForm } from "./codename-form";
import { VenetianMask, Shield, Sparkles } from "lucide-react";
import { Metadata } from "next";
import { getTranslations } from "@/lib/i18n/server";
import { LanguageSwitcher } from "@/components/language-switcher";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("setup");
  return {
    title: t("metaTitle"),
    description: t("metaDescription"),
  };
}

export default async function CodenameSetupPage() {
  const [session, t] = await Promise.all([auth(), getTranslations("setup")]);

  if (!session?.user?.id) {
    redirect("/login?callbackUrl=/setup/codename");
  }

  // If user already has an active codename, no need to redo the ceremony
  if (session.user.codename) {
    redirect("/dashboard");
  }

  return (
    <div className="min-h-screen bg-background text-foreground flex flex-col justify-center items-center p-4 relative overflow-hidden">
      <div className="absolute top-6 right-6 z-20">
        <LanguageSwitcher compact />
      </div>
      {/* Tactical Background Grid & Gradients */}
      <div
        className="absolute inset-0 opacity-[0.04] [background-image:linear-gradient(hsl(var(--foreground)/0.45)_1px,transparent_1px),linear-gradient(90deg,hsl(var(--foreground)/0.45)_1px,transparent_1px)] [background-size:24px_24px] pointer-events-none"
        aria-hidden="true"
      />
      <div
        className="absolute -top-40 -left-40 w-96 h-96 bg-primary/10 rounded-full blur-3xl pointer-events-none"
        aria-hidden="true"
      />
      <div
        className="absolute -bottom-40 -right-40 w-96 h-96 bg-red-900/10 rounded-full blur-3xl pointer-events-none"
        aria-hidden="true"
      />

      <div className="w-full max-w-2xl lg:max-w-3xl relative z-10 my-auto py-8">
        {/* Header Branding */}
        <div className="text-center mb-8 space-y-2">
          <div className="inline-flex items-center justify-center w-14 h-14 rounded-2xl bg-primary/10 border border-primary/30 text-primary mb-3 shadow-lg shadow-primary/10">
            <VenetianMask className="w-7 h-7" />
          </div>
          <div>
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-primary/30 bg-primary/5 text-primary text-[10px] font-mono font-bold tracking-widest uppercase mb-2">
              <Sparkles className="w-3 h-3" /> {t("badge")}
            </div>
          </div>
          <h1 className="text-3xl sm:text-4xl font-black tracking-tight font-headline">
            {t("title")}
          </h1>
          <p className="text-sm sm:text-base text-muted-foreground max-w-lg mx-auto leading-relaxed">
            {t("subtitle")}
          </p>
        </div>

        {/* Form Card */}
        <div className="glass-card rounded-xl border border-foreground/10 p-6 sm:p-8 shadow-2xl backdrop-blur-2xl bg-card/80 relative">
          <div className="absolute inset-x-0 top-0 h-1 bg-gradient-to-r from-transparent via-primary to-transparent" />
          <CodenameForm initialName={session.user.name} />
        </div>

        {/* Footer info */}
        <div className="text-center mt-6 text-[11px] font-mono text-muted-foreground/60 flex items-center justify-center gap-2">
          <Shield className="w-3.5 h-3.5" /> {t("footerProtocol")}
        </div>
      </div>
    </div>
  );
}
