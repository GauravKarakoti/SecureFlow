import type { Metadata, Viewport } from "next";
import { SessionProvider } from "next-auth/react"; // 1. Import the Provider
import { auth } from "@/auth"; // 2. Import your auth config
import "./globals.css";
import { ThemeProvider } from "@/components/theme-provider";
import { Toaster } from "@/components/ui/toaster";
import { I18nProvider } from "@/components/i18n-provider";
import { getLocaleDirection } from "@/lib/i18n/config";
import { getRequestLocale } from "@/lib/i18n/server";

export const metadata: Metadata = {
  title: "SecureFlow | AI Security Gatekeeper",
  description: "AI-Powered Security Gatekeeper for CI/CD Pull Requests",
  icons: {
    icon: [
      { url: "/favicon.ico", sizes: "any" },
      { url: "/icon.svg", type: "image/svg+xml" },
    ],
    apple: [{ url: "/apple-touch-icon.png", sizes: "180x180", type: "image/png" }],
  },
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
};

// 3. Make the layout an async function to fetch the session
export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  // Fetch the session once on the server and reuse it for locale resolution
  const session = await auth();
  const locale = await getRequestLocale(session);
  const dir = getLocaleDirection(locale);

  return (
    <html lang={locale} dir={dir} suppressHydrationWarning>
      <head>
        <script
          id="theme-initializer"
          dangerouslySetInnerHTML={{
            __html: `(function(){try{var k='secureflow-theme';var s=localStorage.getItem(k);var t=(s==='light'||s==='dark'||s==='system')?s:'system';var r=t;if(t==='system'){r=window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';}var el=document.documentElement;el.classList.remove('light','dark');el.classList.add(r);}catch(e){}})();`,
          }}
        />
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link
          href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Roboto:wght@400;500;700&display=swap"
          rel="stylesheet"
        />
      </head>
      <body className="font-body antialiased selection:bg-primary/30 selection:text-primary">
        {/* 4. Wrap your app in the SessionProvider and I18nProvider */}
        <SessionProvider session={session} refetchOnWindowFocus={false}>
          <I18nProvider initialLocale={locale}>
            <ThemeProvider>{children}</ThemeProvider>
            <Toaster />
          </I18nProvider>
        </SessionProvider>
      </body>
    </html>
  );
}
