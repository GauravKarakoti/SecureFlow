---
"secureflow": minor
---

Centralize root SEO/OpenGraph/Twitter card metadata in `src/lib/seo/metadata.ts` (`src/app/layout.tsx`), add dynamic brand social image routes (`src/app/opengraph-image.tsx`, `src/app/twitter-image.tsx`), add `src/app/robots.ts` disallowing `/dashboard` and `/api` plus `src/app/sitemap.ts` for public pages only, exempt metadata routes in `src/proxy.ts`, and add unit tests in `src/lib/seo/metadata.test.ts` (#2643).
