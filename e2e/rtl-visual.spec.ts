import { test, expect } from "./fixtures";
import type { Page, TestInfo } from "@playwright/test";

const FIXED_CLOCK_ISO = "2026-01-15T12:00:00.000Z";

async function setDeterministicLocale(page: Page, locale: "en" | "ar") {
  await page.addInitScript((selectedLocale) => {
    try {
      window.localStorage.setItem("secureflow-locale", selectedLocale);
      window.localStorage.setItem("secureflow-theme", "dark");
    } catch {
      // Ignore storage restriction edge cases
    }
  }, locale);

  await page.context().addCookies([
    {
      name: "secureflow-locale",
      value: locale,
      url: process.env.AUTH_URL || "http://localhost:9002",
    },
  ]);
}

async function stabilizeAndCapture(page: Page, testInfo: TestInfo, name: string) {
  await page.evaluate(() => document.fonts.ready);
  await page.addStyleTag({
    content: `
      *, *::before, *::after {
        animation: none !important;
        transition: none !important;
        caret-color: transparent !important;
      }
    `,
  });
  await page.waitForTimeout(300);
  const screenshot = await page.screenshot({ fullPage: true, animations: "disabled" });
  expect(screenshot.byteLength).toBeGreaterThan(5_000);
  await testInfo.attach(name, { body: screenshot, contentType: "image/png" });
}

test.describe("RTL Layout & Visual Screenshot Verification (#2844)", () => {
  test.use({
    viewport: { width: 1280, height: 900 },
    timezoneId: "UTC",
    locale: "ar-SA",
  });

  test.beforeEach(async ({ page }) => {
    await page.clock.setFixedTime(new Date(FIXED_CLOCK_ISO));
    await page.route("**/images.unsplash.com/**", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "image/svg+xml",
        body: '<svg xmlns="http://www.w3.org/2000/svg" width="80" height="80"><rect width="80" height="80" fill="#6366f1"/></svg>',
      });
    });
  });

  test("mirrors Mission Control navigation under RTL while keeping LTR layout intact", async ({
    page,
  }, testInfo) => {
    await setDeterministicLocale(page, "ar");
    await page.goto("/dashboard", { waitUntil: "domcontentloaded" });

    await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
    await expect(page.locator("html")).toHaveAttribute("lang", "ar");
    await expect(page.locator("aside")).toBeVisible();
    await expect(page.locator("main")).toBeVisible();

    const rtlGeometry = await page.evaluate(() => {
      const aside = document.querySelector("aside");
      const main = document.querySelector("main");
      if (!aside || !main) return null;
      return {
        asideRect: aside.getBoundingClientRect(),
        mainRect: main.getBoundingClientRect(),
      };
    });

    expect(rtlGeometry).not.toBeNull();
    // Under RTL, the desktop sidebar starts on the right edge (to the right of main content).
    expect(rtlGeometry!.asideRect.x).toBeGreaterThanOrEqual(
      rtlGeometry!.mainRect.x + rtlGeometry!.mainRect.width - 2,
    );

    await stabilizeAndCapture(page, testInfo, "rtl-mission-control");

    // Switching back to English restores LTR layout immediately.
    await page.getByTestId("language-switcher").selectOption("en");
    await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
    await expect(page.locator("html")).toHaveAttribute("lang", "en");

    const ltrGeometry = await page.evaluate(() => {
      const aside = document.querySelector("aside");
      const main = document.querySelector("main");
      if (!aside || !main) return null;
      return {
        asideRect: aside.getBoundingClientRect(),
        mainRect: main.getBoundingClientRect(),
      };
    });

    expect(ltrGeometry).not.toBeNull();
    expect(ltrGeometry!.asideRect.x).toBeLessThan(ltrGeometry!.mainRect.x);
  });

  test("renders Findings in RTL with code snippets and file paths forced LTR", async ({
    page,
  }, testInfo) => {
    await setDeterministicLocale(page, "ar");
    await page.goto("/dashboard/findings", { waitUntil: "domcontentloaded" });

    await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
    await expect(page.locator("main")).toBeVisible();

    const filePath = page.locator('[data-testid="finding-file"] span[dir="ltr"]').first();
    if ((await filePath.count()) > 0) {
      const dir = await filePath.evaluate((el) => window.getComputedStyle(el).direction);
      expect(dir).toBe("ltr");
    }

    const codeNodes = page.locator("pre, code, [dir='ltr']");
    const count = await codeNodes.count();
    for (let i = 0; i < Math.min(count, 5); i += 1) {
      const computedDir = await codeNodes
        .nth(i)
        .evaluate((el) => window.getComputedStyle(el).direction);
      expect(computedDir).toBe("ltr");
    }

    await stabilizeAndCapture(page, testInfo, "rtl-findings");
  });

  test("mirrors Defense Strategy cards and dialogs in RTL", async ({ page }, testInfo) => {
    await setDeterministicLocale(page, "ar");
    await page.goto("/dashboard/policies", { waitUntil: "domcontentloaded" });

    await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
    await expect(page.locator("main")).toBeVisible();

    const editButton = page.locator('[data-testid^="edit-policy-"]').first();
    if ((await editButton.count()) > 0 && (await editButton.isEnabled())) {
      await editButton.click();
      const dialog = page.locator('[role="dialog"]').first();
      await expect(dialog).toBeVisible();
      const dialogMetrics = await dialog.evaluate((el) => {
        const dialogRect = el.getBoundingClientRect();
        const closeBtn = el.querySelector("button[class*='end-4'], button:has(svg.lucide-x)");
        const closeRect = closeBtn ? closeBtn.getBoundingClientRect() : null;
        return { dialogRect, closeRect };
      });
      if (dialogMetrics.closeRect) {
        // Close icon at inline-end is on the left half of the dialog in RTL.
        expect(dialogMetrics.closeRect.x).toBeLessThan(
          dialogMetrics.dialogRect.x + dialogMetrics.dialogRect.width / 2,
        );
      }
      await stabilizeAndCapture(page, testInfo, "rtl-policies-dialog");
      await page.keyboard.press("Escape");
    } else {
      await stabilizeAndCapture(page, testInfo, "rtl-defense-strategy");
    }
  });

  test("mirrors Vault Logs tables in RTL", async ({ page }, testInfo) => {
    await setDeterministicLocale(page, "ar");
    await page.goto("/dashboard/audit", { waitUntil: "domcontentloaded" });

    await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
    await expect(page.locator("main")).toBeVisible();

    const firstHeader = page.locator("table th").first();
    if ((await firstHeader.count()) > 0) {
      const textAlign = await firstHeader.evaluate((el) => window.getComputedStyle(el).textAlign);
      expect(textAlign).toBe("right");
    }

    await stabilizeAndCapture(page, testInfo, "rtl-vault-logs");
  });
});
