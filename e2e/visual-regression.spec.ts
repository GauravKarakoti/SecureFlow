import { test, expect } from "./fixtures";
import type { Page } from "@playwright/test";

/**
 * Visual Regression Snapshot Suite (#1871, #2606).
 *
 * Captures baseline screenshots of SecureFlow's four core dashboard surfaces
 * in both dark and light themes:
 *  - Mission Control (`/dashboard`)
 *  - Findings (`/dashboard/findings`)
 *  - Defense Strategy (`/dashboard/policies`)
 *  - Vault Logs (`/dashboard/audit`)
 *
 * Determinism guarantees:
 *  - Fixed viewport: 1280x900
 *  - Fixed timezone (`UTC`) and locale (`en-US`)
 *  - Fixed browser clock (`2026-01-15T12:00:00.000Z`) matching `SECUREFLOW_FIXED_CLOCK_ISO`
 *  - Reduced motion (`reducedMotion: "reduce"`) + CSS transitions/animations/caret disabled
 *  - Pre-hydrated theme via `localStorage("secureflow-theme")` + `emulateMedia({ colorScheme })`
 *  - Pre-waited font loading (`document.fonts.ready`)
 *  - External image URLs fulfilled locally and volatile selectors masked
 */

const FIXED_CLOCK_ISO = "2026-01-15T12:00:00.000Z";

type VisualTheme = "dark" | "light";

interface VisualSurface {
  id: string;
  label: string;
  route: string;
  waitForText?: RegExp;
}

const CORE_SURFACES: readonly VisualSurface[] = [
  {
    id: "mission-control",
    label: "Mission Control",
    route: "/dashboard",
  },
  {
    id: "findings",
    label: "Findings",
    route: "/dashboard/findings",
    waitForText: /Security Findings/i,
  },
  {
    id: "defense-strategy",
    label: "Defense Strategy",
    route: "/dashboard/policies",
  },
  {
    id: "vault-logs",
    label: "Vault Logs",
    route: "/dashboard/audit",
  },
];

const THEMES: readonly VisualTheme[] = ["dark", "light"];

test.describe("Visual Regression Snapshots (#2606)", () => {
  test.skip(
    ({ browserName }) => browserName !== "chromium",
    "Visual regression snapshots are standardized on Chromium to ensure consistent font rasterization.",
  );

  test.use({
    viewport: { width: 1280, height: 900 },
    timezoneId: "UTC",
    locale: "en-US",
  });

  test.beforeEach(async ({ page }) => {
    await page.clock.setFixedTime(new Date(FIXED_CLOCK_ISO));

    // Keep visual snapshots self-contained offline without external network latency.
    await page.route("**/images.unsplash.com/**", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "image/svg+xml",
        body: '<svg xmlns="http://www.w3.org/2000/svg" width="80" height="80"><rect width="80" height="80" fill="#6366f1"/></svg>',
      });
    });

    await page.route("**/api/audit/armoriq*", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ traces: [], total: 0 }),
      });
    });
  });

  async function applyDeterministicTheme(page: Page, theme: VisualTheme) {
    await page.emulateMedia({ colorScheme: theme, reducedMotion: "reduce" });
    await page.addInitScript((selectedTheme) => {
      try {
        window.localStorage.setItem("secureflow-theme", selectedTheme);
      } catch {
        // Ignore storage restriction edge cases
      }
    }, theme);
  }

  async function preparePageForSnapshot(page: Page, theme: VisualTheme) {
    await expect(page.locator("html")).toHaveClass(new RegExp(`\\b${theme}\\b`));
    await page.evaluate(() => document.fonts.ready);

    await page.addStyleTag({
      content: `
        nextjs-portal,
        [data-nextjs-dialog-overlay],
        [data-nextjs-toast] {
          display: none !important;
        }
        *, *::before, *::after {
          animation: none !important;
          animation-duration: 0s !important;
          animation-delay: 0s !important;
          transition: none !important;
          transition-duration: 0s !important;
          transition-delay: 0s !important;
          caret-color: transparent !important;
        }
      `,
    });

    // Allow React hydration, charts, and CountUp counters to settle after clock freeze.
    await page.waitForTimeout(800);
  }

  function getDynamicMasks(page: Page) {
    return [
      page.locator("time"),
      page.locator(".time-ago"),
      page.locator('[data-testid="time-ago"]'),
      page.locator('[data-testid="timestamp"]'),
      page.locator('[data-testid="avatar"]'),
      page.locator('[data-testid="user-avatar"]'),
      page.locator(".animate-pulse"),
      page.locator(".animate-spin"),
    ];
  }

  for (const surface of CORE_SURFACES) {
    for (const theme of THEMES) {
      test(`${surface.label} (${theme} theme)`, async ({ page }) => {
        await applyDeterministicTheme(page, theme);
        await page.goto(surface.route, { waitUntil: "domcontentloaded" });
        await expect(page.locator("main")).toBeVisible();
        if (surface.waitForText) {
          await expect(page.locator("main")).toContainText(surface.waitForText);
        }

        await preparePageForSnapshot(page, theme);

        await expect(page).toHaveScreenshot(`${surface.id}-${theme}.png`, {
          fullPage: true,
          animations: "disabled",
          maxDiffPixelRatio: 0.02,
          mask: getDynamicMasks(page),
        });
      });
    }
  }
});
