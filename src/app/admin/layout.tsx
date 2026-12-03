import { ReactNode } from "react";
import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { getUserRole } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { ShieldAlert } from "lucide-react";
import { AdminSidebarNav, AdminMobileNav } from "@/components/admin/AdminNav";
import { ThemeToggle } from "@/components/theme-toggle";

export default async function AdminLayout({ children }: { children: ReactNode }) {
  const session = await auth();
  const effectiveUser = await resolveUserWithOrgRole(session?.user);
  const role = getUserRole(effectiveUser);

  // Hard gate: only OWNER and ADMIN roles may render anything under /admin.
  if (!session?.user || (role !== "OWNER" && role !== "ADMIN")) {
    redirect("/");
  }

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-[100] focus:px-4 focus:py-2 focus:rounded-md focus:bg-primary focus:text-primary-foreground focus:font-semibold focus:shadow-lg focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2"
      >
        Skip to main content
      </a>

      {/* Desktop sidebar */}
      <aside className="hidden lg:flex w-64 border-r border-border bg-sidebar min-h-screen flex-col gap-6 p-4 sticky top-0 h-screen shrink-0">
        <AdminSidebarNav />
      </aside>

      {/* Main content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Mobile Header */}
        <div className="lg:hidden fixed top-0 inset-x-0 z-40 h-14 bg-sidebar border-b border-border flex items-center justify-between px-4">
          <AdminMobileNav />
          <ThemeToggle />
        </div>

        {/* Desktop Header */}
        <header className="hidden lg:flex h-16 border-b border-border px-8 items-center justify-between glass-card sticky top-0 z-40 shrink-0">
          <div className="text-sm text-muted-foreground flex items-center gap-1">
            <ShieldAlert className="w-4 h-4 text-primary mr-1 animate-pulse" />
            <span className="text-foreground font-semibold uppercase tracking-wider text-xs font-mono">
              SecureFlow System Control
            </span>
          </div>
          <ThemeToggle />
        </header>

        {/* Children content area */}
        <main
          id="main-content"
          tabIndex={-1}
          className="flex-1 p-4 sm:p-6 lg:p-8 overflow-y-auto pt-20 lg:pt-8 focus:outline-none"
        >
          {children}
        </main>
      </div>
    </div>
  );
}
