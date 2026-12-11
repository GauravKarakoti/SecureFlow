import { describe, it, expect, vi } from "vitest";
import fs from "node:fs";
import path from "node:path";

vi.mock("next-auth", () => ({
  default: vi.fn(() => ({
    auth: vi.fn((handler: unknown) => handler),
  })),
}));

import {
  DEFAULT_SITE_URL,
  PUBLIC_SITEMAP_ROUTES,
  ROBOTS_DISALLOWED_PATHS,
  SITE_METADATA,
  buildRobotsConfig,
  buildRootMetadata,
  buildSitemapEntries,
  resolveSiteUrl,
} from "./metadata";
import robotsRoute from "@/app/robots";
import sitemapRoute from "@/app/sitemap";
import { metadata as layoutMetadata } from "@/app/layout";
import { config as proxyConfig } from "@/proxy";

describe("Centralized SEO Metadata, Sitemap, and Robots (#2643)", () => {
  it("resolves canonical site URL with NEXT_PUBLIC_APP_URL -> VERCEL_URL -> default fallback", () => {
    expect(resolveSiteUrl({ NEXT_PUBLIC_APP_URL: "https://security.example.com/" })).toBe(
      "https://security.example.com",
    );
    expect(resolveSiteUrl({ VERCEL_URL: "preview-secureflow.vercel.app" })).toBe(
      "https://preview-secureflow.vercel.app",
    );
    expect(resolveSiteUrl({ NEXT_PUBLIC_APP_URL: "not-a-valid-url" })).toBe(DEFAULT_SITE_URL);
    expect(resolveSiteUrl({})).toBe(DEFAULT_SITE_URL);
  });

  it("defines required title, description, OpenGraph, and Twitter card fields in one place", () => {
    const meta = buildRootMetadata("https://secureflow.example.com");

    expect(meta.metadataBase?.toString()).toBe("https://secureflow.example.com/");
    expect(meta.title).toEqual({
      default: SITE_METADATA.defaultTitle,
      template: SITE_METADATA.titleTemplate,
    });
    expect(meta.description).toBe(SITE_METADATA.description);
    expect(meta.description?.length).toBeGreaterThan(20);
    expect(meta.alternates?.canonical).toBe("/");

    expect(meta.openGraph).toMatchObject({
      type: "website",
      siteName: SITE_METADATA.name,
      title: SITE_METADATA.title,
      description: SITE_METADATA.description,
      url: "https://secureflow.example.com",
    });

    const ogImages = Array.isArray(meta.openGraph?.images) ? meta.openGraph.images : [];
    expect(ogImages).toHaveLength(1);
    expect(ogImages[0]).toMatchObject({
      url: "https://secureflow.example.com/opengraph-image",
      width: 1200,
      height: 630,
      alt: SITE_METADATA.ogImageAlt,
    });

    expect(meta.twitter).toMatchObject({
      card: "summary_large_image",
      title: SITE_METADATA.title,
      description: SITE_METADATA.description,
      images: ["https://secureflow.example.com/twitter-image"],
    });
  });

  it("shares the canonical metadata export in src/app/layout.tsx", () => {
    expect(layoutMetadata.description).toBe(SITE_METADATA.description);
    expect(layoutMetadata.openGraph?.title).toBe(SITE_METADATA.title);
    expect((layoutMetadata.twitter as { card?: string } | undefined)?.card).toBe(
      "summary_large_image",
    );
  });

  it("generates robots.txt rules disallowing /dashboard and /api while pointing to sitemap.xml", () => {
    const robots = buildRobotsConfig("https://secureflow.example.com");
    const routeOutput = robotsRoute();

    for (const cfg of [robots, routeOutput]) {
      const rules = Array.isArray(cfg.rules) ? cfg.rules : [cfg.rules];
      expect(rules.length).toBeGreaterThan(0);
      expect(rules[0]?.userAgent).toBe("*");
      expect(rules[0]?.allow).toBe("/");
      expect(rules[0]?.disallow).toEqual(expect.arrayContaining(["/dashboard", "/api"]));
      expect(rules[0]?.disallow).toEqual([...ROBOTS_DISALLOWED_PATHS]);
      expect(String(cfg.sitemap)).toMatch(/\/sitemap\.xml$/);
    }
  });

  it("generates sitemap.xml entries listing only existing public pages and no private/API routes", () => {
    const entries = buildSitemapEntries("https://secureflow.example.com");
    const routeOutput = sitemapRoute();
    expect(routeOutput.length).toBe(PUBLIC_SITEMAP_ROUTES.length);

    for (const entry of entries) {
      const url = new URL(entry.url);
      expect(url.pathname).not.toMatch(/^\/(dashboard|api|admin|setup)\b/);
    }

    expect(entries.some((e) => e.url === "https://secureflow.example.com")).toBe(true);
    expect(entries.some((e) => e.url === "https://secureflow.example.com/docs")).toBe(true);

    for (const route of PUBLIC_SITEMAP_ROUTES) {
      const pageFile =
        route.path === "/"
          ? path.join(process.cwd(), "src", "app", "page.tsx")
          : path.join(process.cwd(), "src", "app", route.path.slice(1), "page.tsx");
      expect(
        fs.existsSync(pageFile),
        `Missing page.tsx for public sitemap route ${route.path}`,
      ).toBe(true);
    }
  });

  it("excludes robots.txt, sitemap.xml, opengraph-image, and twitter-image in proxy matcher", () => {
    const matcherPattern = proxyConfig.matcher[0]!;
    expect(matcherPattern).toContain("robots\\.txt");
    expect(matcherPattern).toContain("sitemap\\.xml");
    expect(matcherPattern).toContain("opengraph-image");
    expect(matcherPattern).toContain("twitter-image");
  });
});
