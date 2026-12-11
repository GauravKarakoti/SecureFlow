import type { Metadata, MetadataRoute } from "next";

export const DEFAULT_SITE_URL = "https://secure-flow-six.vercel.app";

export const SITE_METADATA = {
  name: "SecureFlow",
  title: "SecureFlow | AI Security Gatekeeper",
  defaultTitle: "SecureFlow | AI Security Gatekeeper",
  titleTemplate: "%s | SecureFlow",
  description:
    "AI-Powered Security Gatekeeper for CI/CD Pull Requests. Catch exposed secrets, insecure defaults, and compliance risks before merge.",
  ogImagePath: "/opengraph-image",
  twitterImagePath: "/twitter-image",
  ogImageWidth: 1200,
  ogImageHeight: 630,
  ogImageAlt: "SecureFlow — AI Security Gatekeeper for CI/CD Pull Requests",
} as const;

export interface SitemapRouteEntry {
  path: string;
  changeFrequency: "always" | "hourly" | "daily" | "weekly" | "monthly" | "yearly" | "never";
  priority: number;
}

/**
 * Only publicly accessible marketing, documentation, legal, and sign-in pages belong
 * in `sitemap.xml`. Private `/dashboard`, `/admin`, `/setup`, and `/api` routes are excluded.
 */
export const PUBLIC_SITEMAP_ROUTES: readonly SitemapRouteEntry[] = [
  { path: "/", changeFrequency: "daily", priority: 1.0 },
  { path: "/docs", changeFrequency: "weekly", priority: 0.8 },
  { path: "/docs/api-playground", changeFrequency: "weekly", priority: 0.7 },
  { path: "/security", changeFrequency: "monthly", priority: 0.7 },
  { path: "/privacy", changeFrequency: "monthly", priority: 0.5 },
  { path: "/terms", changeFrequency: "monthly", priority: 0.5 },
  { path: "/leaderboard", changeFrequency: "daily", priority: 0.6 },
  { path: "/login", changeFrequency: "monthly", priority: 0.4 },
] as const;

export const ROBOTS_DISALLOWED_PATHS = ["/dashboard", "/api", "/admin", "/setup"] as const;

/**
 * Resolves the canonical origin URL for metadata, OpenGraph cards, sitemap, and robots.txt.
 */
export function resolveSiteUrl(env: Record<string, string | undefined> = process.env): string {
  const candidates = [
    env.NEXT_PUBLIC_APP_URL,
    env.VERCEL_URL ? `https://${env.VERCEL_URL}` : undefined,
    DEFAULT_SITE_URL,
  ];

  for (const candidate of candidates) {
    if (!candidate || candidate.trim().length === 0) continue;
    try {
      const parsed = new URL(candidate.trim());
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        return parsed.origin;
      }
    } catch {
      // Try next fallback candidate
    }
  }

  return DEFAULT_SITE_URL;
}

/**
 * Canonical root Next.js metadata definition shared by `src/app/layout.tsx`
 * and verified by unit tests (#2643).
 */
export function buildRootMetadata(siteUrl: string = resolveSiteUrl()): Metadata {
  const origin = resolveSiteUrl({ NEXT_PUBLIC_APP_URL: siteUrl });
  const ogImageUrl = `${origin}${SITE_METADATA.ogImagePath}`;
  const twitterImageUrl = `${origin}${SITE_METADATA.twitterImagePath}`;

  return {
    metadataBase: new URL(origin),
    title: {
      default: SITE_METADATA.defaultTitle,
      template: SITE_METADATA.titleTemplate,
    },
    description: SITE_METADATA.description,
    alternates: {
      canonical: "/",
    },
    openGraph: {
      type: "website",
      siteName: SITE_METADATA.name,
      title: SITE_METADATA.title,
      description: SITE_METADATA.description,
      url: origin,
      images: [
        {
          url: ogImageUrl,
          width: SITE_METADATA.ogImageWidth,
          height: SITE_METADATA.ogImageHeight,
          alt: SITE_METADATA.ogImageAlt,
        },
      ],
    },
    twitter: {
      card: "summary_large_image",
      title: SITE_METADATA.title,
      description: SITE_METADATA.description,
      images: [twitterImageUrl],
    },
    icons: {
      icon: [
        { url: "/favicon.ico", sizes: "any" },
        { url: "/icon.svg", type: "image/svg+xml" },
      ],
      apple: [{ url: "/apple-touch-icon.png", sizes: "180x180", type: "image/png" }],
    },
  };
}

/**
 * Generates `sitemap.xml` entries containing strictly public pages (#2643).
 */
export function buildSitemapEntries(siteUrl: string = resolveSiteUrl()): MetadataRoute.Sitemap {
  const origin = resolveSiteUrl({ NEXT_PUBLIC_APP_URL: siteUrl });
  return PUBLIC_SITEMAP_ROUTES.map((entry) => ({
    url: entry.path === "/" ? origin : `${origin}${entry.path}`,
    changeFrequency: entry.changeFrequency,
    priority: entry.priority,
  }));
}

/**
 * Generates `robots.txt` rules allowing public pages and disallowing private/API paths (#2643).
 */
export function buildRobotsConfig(siteUrl: string = resolveSiteUrl()): MetadataRoute.Robots {
  const origin = resolveSiteUrl({ NEXT_PUBLIC_APP_URL: siteUrl });
  return {
    rules: [
      {
        userAgent: "*",
        allow: "/",
        disallow: [...ROBOTS_DISALLOWED_PATHS],
      },
    ],
    sitemap: `${origin}/sitemap.xml`,
  };
}
