"use client";

import Link from "next/link";
import Image from "next/image";
import { usePathname } from "next/navigation";
import { useSession, signOut } from "next-auth/react";
import { cn } from "@/lib/utils";
import { useEffect, useRef } from "react";
import {
  LayoutDashboard,
  ShieldAlert,
  UserCheck,
  History,
  Lock,
  LogOut,
  Menu,
  X,
  BarChart3,
  Activity,
  Settings,
  Cpu,
  Mail,
  FolderGit2,
  Users,
  Bell,
  Siren,
  Sparkles,
} from "lucide-react";
import { ThemeToggle } from "@/components/theme-toggle";
import { CyberTextReveal } from "@/components/cyber-text-reveal";
import { CyberAvatarReveal } from "@/components/cyber-avatar-reveal";
import { getVersionInfo } from "@/lib/version";
import { NotificationsDropdown } from "@/components/notifications-dropdown";
import { WhatsNewPanel } from "@/components/whats-new-panel";
import type { WhatsNewState } from "@/lib/changelog";
import { LanguageSwitcher } from "@/components/language-switcher";
import { useTranslations } from "@/components/i18n-provider";

// Themed Navigation Items
const NAV_ITEMS = [
  { key: "missionControl", href: "/dashboard", icon: LayoutDashboard },
  { key: "breachAttempts", href: "/dashboard/findings", icon: ShieldAlert },
  { key: "myFindings", href: "/dashboard/my-findings", icon: UserCheck },
  { key: "notifications", href: "/dashboard/notifications", icon: Bell },
  { key: "incidentIntake", href: "/dashboard/incident", icon: Siren },
  { key: "repositories", href: "/dashboard/repositories", icon: FolderGit2 },
  { key: "analytics", href: "/dashboard/analytics", icon: BarChart3 },
  { key: "defenseStrategy", href: "/dashboard/policies", icon: Lock },
  { key: "aiModelHealth", href: "/dashboard/ai-health", icon: Cpu },
  { key: "securityDigest", href: "/dashboard/digest", icon: Mail },
  { key: "teamMembers", href: "/dashboard/members", icon: Users },
  { key: "vaultLogs", href: "/dashboard/audit", icon: History },
  { key: "systemStatus", href: "/dashboard/status", icon: Activity },
  { key: "whatsNew", href: "/dashboard/whats-new", icon: Sparkles },
  { key: "settings", href: "/dashboard/settings", icon: Settings },
] as const;

// ─── SidebarContent ───────────────────────────────────────────────────────────
function SidebarContent({
  onNavClick,
  navLabel = "Dashboard navigation",
}: {
  onNavClick?: () => void;
  navLabel?: string;
}) {
  const pathname = usePathname();
  const { data: session } = useSession();
  const t = useTranslations("nav");
  const roles = (session?.user as any)?.roles || [];
  const isAdmin = roles.includes("ADMIN");

  return (
    <>
      <div className="flex items-center gap-2 px-6 pt-6 pb-4">
        <div className="w-8 h-8 rounded-sm flex items-center justify-center bg-primary glow-primary">
          <Image
            src="/logo.png"
            alt="SecureFlow Logo"
            width={64}
            height={64}
            className="object-contain"
          />
        </div>
        <span className="font-headline font-bold text-lg tracking-widest uppercase">
          SecureFlow
        </span>
      </div>

      <nav aria-label={navLabel} className="flex flex-col gap-1 px-3">
        <p className="text-[10px] font-bold text-muted-foreground uppercase tracking-widest px-3 mb-2 font-mono">
          {t("systemAccess")}
        </p>
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = pathname === item.href;
          return (
            <Link
              key={item.href}
              href={item.href || "#"}
              onClick={onNavClick}
              aria-current={isActive ? "page" : undefined}
              className={cn(
                "flex items-center gap-3 px-3 py-2.5 min-h-[44px] rounded-sm text-sm font-bold uppercase tracking-wide transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                isActive
                  ? "bg-primary/10 text-primary border-s-2 border-primary"
                  : "text-muted-foreground hover:bg-foreground/5 hover:text-foreground border-s-2 border-transparent forced-colors:border-transparent",
              )}
            >
              <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
              {t(item.key)}
            </Link>
          );
        })}
        {isAdmin && (
          <>
            <div className="my-4 border-t border-border/60"></div>
            <Link
              href="/admin"
              onClick={onNavClick}
              aria-current={pathname?.startsWith("/admin") ? "page" : undefined}
              className={cn(
                "flex items-center gap-3 px-3 py-2.5 min-h-[44px] rounded-sm text-sm font-bold uppercase tracking-wide transition-all mt-4 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                pathname?.startsWith("/admin")
                  ? "bg-red-500/10 text-red-700 dark:text-red-400 border-s-2 border-red-600 dark:border-red-500"
                  : "text-muted-foreground hover:bg-foreground/5 hover:text-foreground border-s-2 border-transparent forced-colors:border-transparent",
              )}
            >
              <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
              {t("adminPortal")}
            </Link>
          </>
        )}
      </nav>

      <div className="mt-auto px-4 py-3 border-t border-border/50 text-[11px] text-muted-foreground flex items-center justify-between font-mono">
        <span>v{getVersionInfo().version}</span>
        <Link
          href="/api/version"
          target="_blank"
          className="text-muted-foreground hover:text-foreground transition-colors"
        >
          {t("api")}
        </Link>
      </div>
    </>
  );
}

// ─── Desktop Sidebar ──────────────────────────────────────────────────────────
export function DashboardSidebar() {
  return (
    <aside className="hidden lg:flex w-64 border-e border-white/5 bg-sidebar min-h-screen flex-col gap-8">
      <SidebarContent />
    </aside>
  );
}

// ─── Mobile Drawer ────────────────────────────────────────────────────────────
export function MobileDrawer({ open, onClose }: { open: boolean; onClose: () => void }) {
  const t = useTranslations("nav");
  const drawerRef = useRef<HTMLDivElement>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    document.body.style.overflow = open ? "hidden" : "";
    if (drawerRef.current) {
      drawerRef.current.inert = !open;
    }

    if (open) {
      previousFocusRef.current = document.activeElement as HTMLElement | null;
      wasOpenRef.current = true;
      const focusTarget = drawerRef.current?.querySelector<HTMLElement>(
        'button, a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
      );
      focusTarget?.focus();
    } else if (wasOpenRef.current) {
      wasOpenRef.current = false;
      previousFocusRef.current?.focus();
    }

    return () => {
      document.body.style.overflow = "";
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }

      if (e.key !== "Tab" || !drawerRef.current) return;
      const focusables = Array.from(
        drawerRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      );
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];

      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [open, onClose]);

  return (
    <>
      {/* Backdrop */}
      <div
        className={cn(
          "fixed inset-0 z-40 bg-black/60 backdrop-blur-sm transition-opacity duration-300 lg:hidden",
          open ? "opacity-100 pointer-events-auto" : "opacity-0 pointer-events-none",
        )}
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Drawer Panel */}
      <div
        ref={drawerRef}
        role={open ? "dialog" : undefined}
        aria-modal={open ? true : undefined}
        aria-label="Mobile navigation menu"
        aria-hidden={!open}
        data-testid="mobile-drawer"
        className={cn(
          "fixed top-0 start-0 z-50 h-full w-72 max-w-[85vw] bg-sidebar border-e border-border flex flex-col gap-4 overflow-y-auto overscroll-contain transition-transform duration-300 ease-in-out lg:hidden",
          open
            ? "translate-x-0 pointer-events-auto"
            : "-translate-x-full rtl:translate-x-full pointer-events-none",
        )}
      >
        <div className="flex justify-end px-4 pt-4">
          <button
            type="button"
            onClick={onClose}
            tabIndex={open ? 0 : -1}
            className="w-11 h-11 min-w-[44px] min-h-[44px] flex items-center justify-center rounded-full text-muted-foreground hover:text-foreground hover:bg-foreground/5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            aria-label={t("closeMenu")}
          >
            <X className="w-5 h-5" aria-hidden="true" />
          </button>
        </div>

        <SidebarContent onNavClick={onClose} navLabel="Mobile dashboard navigation" />
      </div>
    </>
  );
}

// ─── Header ───────────────────────────────────────────────────────────────────
export function DashboardHeader({
  user,
  menuOpen = false,
  onMenuClick,
  initialWhatsNew,
}: {
  user?: {
    name?: string | null;
    email?: string | null;
    image?: string | null;
    codename?: string | null;
  };
  menuOpen?: boolean;
  onMenuClick?: () => void;
  initialWhatsNew?: WhatsNewState;
}) {
  const t = useTranslations("nav");
  return (
    <header className="h-16 border-b border-white/5 px-3 sm:px-8 flex items-center justify-between gap-2 glass-card sticky top-0 z-40">
      {/* ── Left: breadcrumb + username ───────────────────────── */}
      <div className="flex items-center gap-2 sm:gap-3 min-w-0">
        {/* Hamburger — mobile only */}
        <button
          type="button"
          onClick={onMenuClick}
          data-testid="mobile-menu-button"
          aria-expanded={menuOpen}
          className="lg:hidden shrink-0 w-11 h-11 min-w-[44px] min-h-[44px] flex items-center justify-center rounded-full text-muted-foreground hover:text-foreground hover:bg-foreground/5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          aria-label={t("openMenu")}
        >
          <Menu className="w-5 h-5" aria-hidden="true" />
        </button>

        <div className="text-sm text-muted-foreground flex items-center gap-1 min-w-0 truncate">
          <span className="text-foreground font-medium hidden xs:inline sm:inline">
            {t("userLabel")}
          </span>
          <span className="hidden xs:inline sm:inline">/</span>
          {/* Username — scrambles into real name on hover (see CyberTextReveal) */}
          <CyberTextReveal codename={user?.codename} realName={user?.name} />
        </div>

        {/* Quick Command Palette trigger shortcut button */}
        <button
          type="button"
          onClick={() => {
            window.dispatchEvent(new KeyboardEvent("keydown", { key: "k", ctrlKey: true }));
          }}
          className="hidden md:inline-flex items-center gap-2 px-2.5 py-1 text-xs text-muted-foreground hover:text-foreground bg-foreground/5 hover:bg-foreground/10 border border-border rounded-md transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring min-h-[44px]"
          title={t("openCommandPalette")}
        >
          <span className="text-[11px] font-mono">{t("searchCommands")}</span>
          <kbd
            aria-hidden="true"
            className="text-[10px] font-mono px-1 py-0.5 bg-muted border border-border rounded"
          >
            ⌘K
          </kbd>
        </button>
      </div>

      {/* ── Right: what's new + notifications + language switcher + theme toggle + avatar + logout ── */}
      <div className="flex items-center gap-1 sm:gap-3 shrink-0">
        {/* What's New Panel (#3080) */}
        <WhatsNewPanel initialState={initialWhatsNew} />

        {/* Notifications Dropdown (#1979) */}
        <NotificationsDropdown />

        {/* Language Switcher (#2367) */}
        <LanguageSwitcher compact />

        {/* ThemeToggle is next to avatar */}
        <ThemeToggle />

        {/* Avatar — glitch-dissolves between VenetianMask and GitHub avatar (see CyberAvatarReveal) */}
        <CyberAvatarReveal image={user?.image} name={user?.name} />

        {/* Logout Button */}
        <button
          type="button"
          onClick={() => signOut({ callbackUrl: "/" })}
          className="w-11 h-11 min-w-[44px] min-h-[44px] flex items-center justify-center rounded-full text-muted-foreground hover:text-foreground hover:bg-foreground/5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          title={t("logOut")}
          aria-label={t("logOut")}
        >
          <LogOut className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>
    </header>
  );
}
