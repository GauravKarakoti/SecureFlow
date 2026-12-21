import Link from "next/link";
import { Button } from "@/components/ui/button";
import {
  Shield,
  ArrowRight,
  Search,
  Cpu,
  ChevronDown,
  GitPullRequest,
  ScanSearch,
  GitMerge,
  GitBranch,
  Trophy,
  Terminal,
  Package,
  Workflow,
  Blocks,
  Download,
  Code,
  Puzzle,
} from "lucide-react";
import Image from "next/image";
import { LoginButton } from "@/components/ui/login-button";
import { ThemeToggle } from "@/components/theme-toggle";
import { unstable_cache } from "next/cache";
import InteractiveDemo from "@/components/landing/InteractiveDemo";
import { getLandingStats } from "@/lib/metrics/landing-stats";
import { ScrollToTop } from "@/components/scroll-to-top/ScrollToTop";
import { Footer } from "@/components/footer";

export const dynamic = "force-dynamic";

const getCachedLandingStats = unstable_cache(() => getLandingStats(), ["landing-stats"], {
  revalidate: 60,
  tags: ["landing-stats"],
});

// Published packages and extensions linked from the navbar (#2170, #2948, #3038). Labels are
// icon-only below xl (below 2xl for `compact` links, which also hide below sm like the
// CLI link, so the bar stays on one row), so each link carries its own accessible name.
const packageLinks = [
  {
    href: "https://www.npmjs.com/package/@secureflow/api-client",
    label: "API Client",
    title: "API Client on npm",
    ariaLabel: "SecureFlow API Client on npm (opens in a new tab)",
    icon: Package,
    compact: false,
  },
  {
    href: "https://github.com/marketplace/actions/secureflow-security-scan",
    label: "GitHub Action",
    title: "GitHub Action on the Marketplace",
    ariaLabel: "SecureFlow Security Scan GitHub Action on the Marketplace (opens in a new tab)",
    icon: Workflow,
    compact: false,
  },
  {
    href: "https://github.com/GauravKarakoti/homebrew-tap/blob/main/Formula/secureflow.rb",
    label: "Homebrew",
    title: "SecureFlow CLI on Homebrew",
    ariaLabel: "SecureFlow CLI on Homebrew (opens in a new tab)",
    icon: Download,
    compact: true,
  },
  {
    href: "https://open-vsx.org/extension/gauravkarakoti/secureflow-vscode",
    label: "VS Code",
    title: "VS Code extension on Open VSX",
    ariaLabel: "SecureFlow VS Code extension on Open VSX (opens in a new tab)",
    icon: Code,
    compact: true,
  },
  {
    href: "https://plugins.jetbrains.com/plugin/37532-secureflow",
    label: "JetBrains",
    title: "JetBrains plugin on the JetBrains Marketplace",
    ariaLabel: "SecureFlow JetBrains plugin on the JetBrains Marketplace (opens in a new tab)",
    icon: Puzzle,
    compact: true,
  },
  {
    href: "https://github.com/GauravKarakoti/SecureFlow/releases",
    label: "Extensions",
    title: "Extensions and releases on GitHub",
    ariaLabel: "SecureFlow extensions and releases on GitHub (opens in a new tab)",
    icon: Blocks,
    compact: true,
  },
];

export default async function LandingPage() {
  const stats = await getCachedLandingStats();
  const { prsCount, secretsCount, reposCount, scanAverage } = stats;

  return (
    <div className="min-h-screen bg-background text-foreground flex flex-col">
      {/* Navigation */}
      <nav className="border-b border-white/10 px-4 sm:px-6 py-4 flex flex-wrap items-center justify-end gap-x-2 sm:gap-x-4 gap-y-3 glass-card sticky top-0 z-50">
        <div className="mr-auto flex items-center gap-2 flex-shrink-0">
          <div className="w-8 h-8 rounded-lg flex items-center justify-center bg-primary glow-primary">
            <Image
              src="/logo.png"
              alt="SecureFlow Logo"
              width={64}
              height={64}
              className="object-contain"
            />
          </div>
          <span className="font-headline font-bold text-xl tracking-widest uppercase">
            SecureFlow
          </span>
        </div>

        {/* Sits next to the logo on small screens; the buttons wrap to a second row there. */}
        <div className="flex items-center gap-1 xl:gap-4">
          {packageLinks.map(({ href, label, title, ariaLabel, icon: Icon, compact }) => (
            <Link
              key={href}
              href={href}
              target="_blank"
              rel="noopener noreferrer"
              aria-label={ariaLabel}
              title={title}
              className={`min-h-[44px] min-w-[44px] ${
                compact
                  ? "hidden sm:inline-flex 2xl:min-h-0 2xl:min-w-0"
                  : "inline-flex xl:min-h-0 xl:min-w-0"
              } items-center justify-center gap-2 text-sm font-bold uppercase tracking-wide text-muted-foreground hover:text-primary transition-colors`}
            >
              <Icon className="w-4 h-4" aria-hidden="true" />
              <span className={compact ? "hidden 2xl:inline" : "hidden xl:inline"}>{label}</span>
            </Link>
          ))}
        </div>

        <div className="flex items-center gap-2 sm:gap-4">
          <div className="flex items-center gap-4">
            <ThemeToggle />
          </div>
          <Link
            href="/leaderboard"
            className="hidden sm:inline-flex items-center gap-2 text-sm font-bold uppercase tracking-wide text-muted-foreground hover:text-primary transition-colors"
          >
            <Trophy className="w-4 h-4" />
            Leaderboard
          </Link>
          <Link
            href="https://www.npmjs.com/package/secureflow-cli"
            target="_blank"
            rel="noopener noreferrer"
            className="hidden sm:inline-flex items-center gap-2 text-sm font-bold uppercase tracking-wide text-muted-foreground hover:text-primary transition-colors"
          >
            <Terminal className="w-4 h-4" />
            CLI
          </Link>
          <LoginButton />
          <Link href={process.env.GITHUB_APP_URL || "/setup"}>
            <Button className="bg-primary text-background hover:bg-primary/90 glow-primary rounded-sm font-bold uppercase tracking-wide cursor-pointer">
              <GitBranch className="w-4 h-4 mr-2" />
              Engage System
            </Button>
          </Link>
        </div>
      </nav>

      {/* Hero Section */}
      <section className="relative pt-12 md:pt-16 pb-20 md:pb-32 px-4 sm:px-6 overflow-hidden">
        <div className="absolute top-0 left-1/2 -translate-x-1/2 w-full h-[600px] bg-[radial-gradient(circle_at_center,rgba(229,9,20,0.15)_0%,transparent_70%)] pointer-events-none" />

        <div className="max-w-6xl mx-auto text-center relative z-10">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-sm bg-primary/10 border border-primary/20 text-xs font-bold text-primary mb-6 tracking-widest">
            <span className="flex h-2 w-2 rounded-full bg-primary animate-pulse" />
            SECURITY BARRIER ENGAGED
          </div>
          <h1 className="font-headline text-4xl sm:text-5xl md:text-6xl lg:text-7xl font-bold tracking-tighter mb-6 md:mb-8 leading-tight uppercase">
            The Digital Heist <br />
            <span className="text-gradient">Defense System</span>
          </h1>
          <p className="text-base sm:text-lg text-muted-foreground max-w-2xl mx-auto mb-4 leading-relaxed px-2 font-medium">
            In this heist... we&apos;re not stealing. We&apos;re protecting digital information.
          </p>
          <p className="text-sm text-muted-foreground max-w-2xl mx-auto mb-8 md:mb-10 leading-relaxed px-2">
            Every heist needs a plan... We make sure hackers don&apos;t have one. &ldquo;The
            Professor&rdquo; orchestrates your CI/CD, scanning every PR for leaks before they breach
            The Vault.
          </p>
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-center gap-4 w-full sm:w-auto mb-16">
            <Link href="/docs">
              <Button
                size="lg"
                className="h-14 px-8 text-lg bg-primary text-background hover:bg-primary/90 hover:scale-105 transition-all duration-300 glow-primary font-bold uppercase rounded-sm cursor-pointer"
              >
                Initiate Defense
                <ArrowRight className="ml-2 w-5 h-5" />
              </Button>
            </Link>
            <Link
              href="https://secureflow-docs.netlify.app"
              target="_blank"
              rel="noopener noreferrer"
            >
              <Button
                size="lg"
                variant="ghost"
                className="h-14 px-8 text-lg border border-transparent hover:border-primary/30 hover:bg-primary/5 hover:scale-105 transition-all duration-300 cursor-pointer"
              >
                {" "}
                View Documentation
              </Button>
            </Link>
          </div>
        </div>

        {/* Hero Interactive Terminal & Counters */}
        <div className="max-w-5xl mx-auto px-2 sm:px-4 relative z-10">
          <InteractiveDemo
            prsCount={prsCount}
            secretsCount={secretsCount}
            reposCount={reposCount}
            scanAverage={scanAverage}
          />
        </div>

        <div className="flex justify-center mt-12 animate-bounce">
          <a
            href="#features"
            className="text-muted-foreground hover:text-primary transition-colors"
          >
            <ChevronDown className="w-8 h-8" />
          </a>
        </div>
      </section>

      {/* Features Grid */}
      <section id="features" className="pt-6 pb-14 px-6 border-t border-white/5 bg-black/40">
        <div className="max-w-6xl mx-auto">
          <div className="text-center mb-20">
            <h2 className="font-headline text-3xl md:text-5xl font-bold mb-4 uppercase tracking-tight">
              Bella Ciao for Hackers
            </h2>
            <p className="text-muted-foreground text-lg">
              The system stops them before they even start.
            </p>
          </div>
          <div className="grid md:grid-cols-3 gap-8">
            <FeatureCard
              icon={<Search className="text-primary w-6 h-6" />}
              title="The Watcher"
              description="Deep-context scanning for API keys and vulnerability signatures. Nothing gets past the perimeter."
            />
            <FeatureCard
              icon={<Cpu className="text-primary w-6 h-6" />}
              title="The Professor"
              description="Our AI engine calculates the exact risk and dictates the remediation strategy with cold precision."
            />
            <FeatureCard
              icon={<Shield className="text-primary w-6 h-6" />}
              title="Defense Strategy"
              description="Define custom merge gates based on severity. Automate your security decisions at scale."
            />
          </div>
        </div>
      </section>

      <section className="py-20 px-6">
        <div className="max-w-6xl mx-auto">
          <div className="text-center mb-16">
            <h2 className="font-headline text-3xl md:text-5xl font-bold mb-4">
              How SecureFlow Works
            </h2>
            <p className="text-muted-foreground text-lg">
              Secure every pull request in three simple steps.
            </p>
          </div>

          <div className="grid md:grid-cols-3 gap-8">
            <div className="glass-card p-8 rounded-2xl border border-white/5 hover:border-primary/20 transition-all duration-300 hover:-translate-y-2">
              <div className="w-14 h-14 rounded-full bg-primary/10 flex items-center justify-center mb-6">
                <GitPullRequest className="w-7 h-7 text-primary" />
              </div>
              <h3 className="text-xl font-bold mb-3">1. Open a Pull Request</h3>
              <p className="text-muted-foreground">
                Developers create a pull request as part of their normal workflow.
              </p>
            </div>

            <div className="glass-card p-8 rounded-2xl border border-white/5 hover:border-primary/20 transition-all duration-300 hover:-translate-y-2">
              <div className="w-14 h-14 rounded-full bg-primary/10 flex items-center justify-center mb-6">
                <ScanSearch className="w-7 h-7 text-primary" />
              </div>
              <h3 className="text-xl font-bold mb-3">2. Automated Security Scan</h3>
              <p className="text-muted-foreground">
                SecureFlow detects secrets, vulnerabilities, and risky code before merging.
              </p>
            </div>

            <div className="glass-card p-8 rounded-2xl border border-white/5 hover:border-primary/20 transition-all duration-300 hover:-translate-y-2">
              <div className="w-14 h-14 rounded-full bg-primary/10 flex items-center justify-center mb-6">
                <GitMerge className="w-7 h-7 text-primary" />
              </div>
              <h3 className="text-xl font-bold mb-3">3. Merge with Confidence</h3>
              <p className="text-muted-foreground">
                Only secure pull requests move forward, helping teams ship safely.
              </p>
            </div>
          </div>
        </div>
      </section>

      <Footer />
      <ScrollToTop />
    </div>
  );
}

function FeatureCard({
  icon,
  title,
  description,
}: {
  icon: React.ReactNode;
  title: string;
  description: string;
}) {
  return (
    <div className="p-8 rounded-sm bg-black/60 border border-white/10 hover:border-primary/50 hover:-translate-y-2 hover:shadow-2xl hover:shadow-primary/10 transition-all duration-300 group relative overflow-hidden">
      <div className="absolute top-0 left-0 w-full h-1 bg-primary/20 group-hover:bg-primary transition-colors" />
      <div className="w-12 h-12 rounded-sm bg-white/5 border border-white/10 flex items-center justify-center mb-6 group-hover:bg-primary/10 transition-colors">
        {icon}
      </div>
      <h3 className="font-headline text-xl font-bold mb-3 uppercase tracking-wide">{title}</h3>
      <p className="text-muted-foreground leading-relaxed">{description}</p>
    </div>
  );
}
