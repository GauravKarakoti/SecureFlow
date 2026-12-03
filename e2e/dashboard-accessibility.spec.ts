import { expect, test, setMockSession } from "./fixtures";
import AxeBuilder from "@axe-core/playwright";
import type { Result, NodeResult } from "axe-core";

/**
 * Known accessibility exceptions allow-list.
 * Each entry must be documented with an issue link and rationale.
 *
 * Example structure:
 * {
 *   ruleId: "color-contrast",
 *   selector: ".cyber-badge-dim",
 *   reason: "Low contrast neon cyber-theme badges scheduled for redesign",
 *   issue: "https://github.com/GauravKarakoti/SecureFlow/issues/1620",
 * }
 */
export interface AccessibilityException {
  ruleId: string;
  selector?: string;
  reason: string;
  issue: string;
}

export const KNOWN_A11Y_EXCEPTIONS: AccessibilityException[] = [
  // Documented allow-list items for existing known issues can be placed here.
  // Currently, the dashboard is evaluated for serious and critical violations.
];

/**
 * Filter out known allow-listed violations from axe results
 */
function filterAllowedViolations(
  violations: Result[],
  exceptions: AccessibilityException[],
): Result[] {
  return violations
    .map((violation) => {
      // If the rule is explicitly ignored for all selectors
      const ruleExceptions = exceptions.filter((e) => e.ruleId === violation.id);
      if (ruleExceptions.some((e) => !e.selector)) {
        return null;
      }

      // Filter nodes that match selectors in exceptions
      const remainingNodes = violation.nodes.filter((node: NodeResult) => {
        const targetString = Array.isArray(node.target)
          ? node.target.join(" ")
          : String(node.target);
        return !ruleExceptions.some((e) => e.selector && targetString.includes(e.selector));
      });

      if (remainingNodes.length === 0) {
        return null;
      }

      return {
        ...violation,
        nodes: remainingNodes,
      };
    })
    .filter((v): v is Result => v !== null);
}

test.describe("Mission Control Dashboard - Accessibility (a11y)", () => {
  const mainDashboardRoutes = [
    { name: "Mission Control (Overview)", path: "/dashboard", heading: "Risk Overview" },
    {
      name: "Findings (Breach Attempts)",
      path: "/dashboard/findings",
      heading: "Security Findings",
    },
    { name: "Analytics", path: "/dashboard/analytics", heading: "Analytics & Trends" },
    { name: "Policies (Defense Strategy)", path: "/dashboard/policies", heading: "The Rules" },
    { name: "Audit Logs (Vault Logs)", path: "/dashboard/audit", heading: "Audit Logs" },
    { name: "Admin Portal", path: "/admin", heading: "Dashboard Overview" },
  ];

  for (const themeMode of ["light", "dark"] as const) {
    for (const route of mainDashboardRoutes) {
      test(`accessibility check for ${route.name} (${route.path}) [${themeMode} mode]`, async ({
        page,
      }) => {
        await page.addInitScript((mode) => {
          window.localStorage.setItem("secureflow-theme", mode);
          document.documentElement.classList.remove("light", "dark");
          document.documentElement.classList.add(mode);
        }, themeMode);

        // Mock common API routes if necessary to allow complete layout rendering
        await page.route("**/api/audit/armoriq*", async (r) => {
          await r.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({ traces: [], total: 0 }),
          });
        });

        const response = await page.goto(route.path, { waitUntil: "load" });
        expect(response?.status() ?? 200).toBeLessThan(400);

        // Ensure page body and main heading actually rendered (never silently scan an error boundary)
        await expect(page.locator("body")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByRole("heading", { name: route.heading })).toBeVisible({
          timeout: 15_000,
        });

        // Run axe accessibility scan
        const accessibilityScanResults = await new AxeBuilder({ page })
          .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
          .analyze();

        // Only fail on 'serious' or 'critical' violations as per specification
        const severeViolations = accessibilityScanResults.violations.filter((v) =>
          ["serious", "critical"].includes(v.impact ?? ""),
        );

        const unhandledViolations = filterAllowedViolations(
          severeViolations,
          KNOWN_A11Y_EXCEPTIONS,
        );

        // Detailed assertion error message if violations are found
        const violationSummary = unhandledViolations
          .map(
            (v) =>
              `[${v.impact?.toUpperCase()}] ${v.id}: ${v.help} (${v.helpUrl})\n` +
              v.nodes
                .map((n) => `  - Target: ${n.target.join(", ")}\n    HTML: ${n.html}`)
                .join("\n"),
          )
          .join("\n\n");

        expect(
          unhandledViolations,
          `Found serious/critical accessibility violations on ${route.path} (${themeMode}):\n${violationSummary}`,
        ).toEqual([]);
      });
    }
  }

  test("skip-to-content link moves keyboard focus directly to main content", async ({ page }) => {
    await page.goto("/dashboard", { waitUntil: "load" });
    await expect(page.getByRole("heading", { name: "Risk Overview" })).toBeVisible({
      timeout: 15_000,
    });

    await page.keyboard.press("Tab");
    const skipLink = page.getByRole("link", { name: "Skip to main content" });
    await expect(skipLink).toBeFocused();

    await page.keyboard.press("Enter");
    const focusedMainId = await page.evaluate(() => document.activeElement?.id);
    expect(focusedMainId).toBe("main-content");
  });

  test("Recharts visualizations expose accessible region and data table alternatives", async ({
    page,
  }) => {
    await page.goto("/dashboard", { waitUntil: "load" });
    await expect(page.getByRole("heading", { name: "Risk Overview" })).toBeVisible({
      timeout: 15_000,
    });

    const chartRegion = page.getByRole("region", {
      name: "Daily scan activity chart over the last 30 days",
    });
    if ((await chartRegion.count()) > 0) {
      await expect(chartRegion).toBeVisible();
      await expect(
        chartRegion.locator("table caption", { hasText: /Daily scan activity/i }),
      ).toBeAttached();
    }
  });

  test("core flow: sign-in page passes axe checks and is operable via keyboard only", async ({
    page,
  }) => {
    await setMockSession(page, "none");
    await page.goto("/login", { waitUntil: "load" });
    await expect(page.getByRole("heading", { name: /Welcome/i })).toBeVisible({
      timeout: 15_000,
    });

    const results = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
      .analyze();
    const severe = results.violations.filter((v) =>
      ["serious", "critical"].includes(v.impact ?? ""),
    );
    expect(severe).toEqual([]);

    const signInButton = page.getByRole("button", { name: /Continue with GitHub/i });
    await signInButton.focus();
    await expect(signInButton).toBeFocused();
  });

  test("core flow: view findings, verify severity text, and trap/restore focus in Save View modal using keyboard only", async ({
    page,
  }) => {
    await page.goto("/dashboard/findings", { waitUntil: "load" });
    await expect(page.getByRole("heading", { name: "Security Findings" })).toBeVisible({
      timeout: 15_000,
    });

    // Verify severity is conveyed with text and status semantics
    const severityBadge = page.getByTestId("finding-severity").first().locator('[role="status"]');
    if ((await severityBadge.count()) > 0) {
      await expect(severityBadge).toBeVisible();
      const text = (await severityBadge.textContent())?.trim() ?? "";
      expect(text.length).toBeGreaterThan(0);
    }

    // Expand first finding using keyboard Enter
    const firstTrigger = page.locator('[data-finding-row-trigger="true"]').first();
    if ((await firstTrigger.count()) > 0) {
      await firstTrigger.focus();
      await expect(firstTrigger).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(firstTrigger).toHaveAttribute("aria-expanded", "true");
    }

    // Open Save View modal via keyboard, verify focus stays trapped inside dialog and restores on Escape
    const saveViewTrigger = page.getByRole("button", { name: /Save view/i });
    await saveViewTrigger.focus();
    await page.keyboard.press("Enter");

    const dialog = page.getByRole("dialog", { name: "Save Current View" });
    await expect(dialog).toBeVisible();

    for (let i = 0; i < 6; i++) {
      await page.keyboard.press("Tab");
      const focusInsideDialog = await page.evaluate(() => {
        const active = document.activeElement;
        const dlg = document.querySelector('[role="dialog"]');
        return Boolean(active && dlg && dlg.contains(active));
      });
      expect(focusInsideDialog).toBe(true);
    }

    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(saveViewTrigger).toBeFocused();
  });

  test("core flow: toggle a policy switch using keyboard only", async ({ page }) => {
    await page.goto("/dashboard/policies", { waitUntil: "load" });
    await expect(page.getByRole("heading", { name: "The Rules" })).toBeVisible({
      timeout: 15_000,
    });

    const firstSwitch = page.getByRole("switch").first();
    await expect(firstSwitch).toBeVisible();
    const beforeState = await firstSwitch.getAttribute("aria-checked");

    await firstSwitch.focus();
    await expect(firstSwitch).toBeFocused();
    await page.keyboard.press("Space");

    const expectedAfter = beforeState === "true" ? "false" : "true";
    await expect(firstSwitch).toHaveAttribute("aria-checked", expectedAfter, {
      timeout: 5_000,
    });
  });

  test("keyboard navigation through main interactive elements on dashboard", async ({ page }) => {
    await page.goto("/dashboard", { waitUntil: "load" });
    await expect(page.getByRole("heading", { name: "Risk Overview" })).toBeVisible({
      timeout: 15_000,
    });

    // Press Tab multiple times to verify keyboard reachability
    await page.keyboard.press("Tab");
    const activeTagName = await page.evaluate(() => document.activeElement?.tagName);
    expect(["A", "BUTTON", "INPUT", "DIV"]).toContain(activeTagName);

    // Verify Tab reaches focused interactive elements without throwing
    for (let i = 0; i < 5; i++) {
      await page.keyboard.press("Tab");
    }
    const focusedElement = await page.evaluate(() => ({
      tagName: document.activeElement?.tagName,
      hasVisibleFocus: document.activeElement !== document.body,
    }));
    expect(focusedElement.hasVisibleFocus).toBe(true);
  });

  test("preserves visible focus indicators and interactive borders in forced-colors mode (#2168)", async ({
    page,
  }) => {
    await page.emulateMedia({ forcedColors: "active" });

    for (const path of [
      "/dashboard/findings",
      "/dashboard/policies",
      "/dashboard/analytics",
      "/dashboard/settings",
    ]) {
      await page.goto(path, { waitUntil: "load" });
      await expect(page.locator("body")).toBeVisible({ timeout: 15_000 });

      const forcedColorsActive = await page.evaluate(
        () => window.matchMedia("(forced-colors: active)").matches,
      );
      expect(forcedColorsActive).toBe(true);

      await page.keyboard.press("Tab");
      const focusStyles = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el || el === document.body) return null;
        const style = window.getComputedStyle(el);
        return {
          tagName: el.tagName,
          outlineStyle: style.outlineStyle,
          outlineWidth: style.outlineWidth,
        };
      });

      expect(focusStyles).not.toBeNull();
      expect(focusStyles?.outlineStyle).not.toBe("none");
      expect(focusStyles?.outlineWidth).not.toBe("0px");
    }
  });
});
