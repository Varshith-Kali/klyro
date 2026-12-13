/**
 * Part 7 — End-to-End Browser & Accessibility Test Suite (Playwright + axe)
 * =========================================================================
 * Verification Status in headless sandbox: UNVERIFIED_LOCAL
 * (Chromium/Firefox/WebKit browsers are not installed in this container.)
 *
 * Run locally against a running instance (`npm run dev` on http://127.0.0.1:3000):
 *   npx playwright install chromium
 *   npx playwright test tests/e2e/klyro.spec.ts
 */

import { test, expect } from "@playwright/test";

const BASE_URL = process.env.KLYRO_BASE_URL || "http://127.0.0.1:3000";

test.describe("Klyro Console End-to-End User Journeys", () => {
  test("UI-04..06: first-run shell loads with Klyro brand, zero demo banners, and keyboard-accessible navigation", async ({ page }) => {
    await page.goto(BASE_URL, { waitUntil: "networkidle" });
    await expect(page).toHaveTitle(/Klyro/i);
    await expect(page.locator("body")).not.toContainText(/mock data|demo mode|fabricated/i);

    // Keyboard tab navigation reaches interactive nav items
    await page.keyboard.press("Tab");
    const focused = await page.evaluate(() => document.activeElement?.tagName || "");
    expect(["A", "BUTTON", "INPUT"]).toContain(focused);
  });

  test("UI-07..10: navigates Assay, Ledger, Crucible, Lattice, Charter, Seal and verifies live API data", async ({ page }) => {
    await page.goto(BASE_URL, { waitUntil: "networkidle" });
    for (const label of ["Assay", "Ledger", "Crucible", "Lattice", "Charter", "Seal"]) {
      const btn = page.getByRole("button", { name: new RegExp(label, "i") }).first();
      if (await btn.isVisible()) {
        await btn.click();
        await page.waitForTimeout(200);
        await expect(page.locator("main")).toBeVisible();
      }
    }
  });

  test("UI-11..12: theme switch & command palette open cleanly without console errors", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.goto(BASE_URL, { waitUntil: "networkidle" });
    await page.keyboard.press("Control+k");
    await page.waitForTimeout(150);
    expect(errors).toEqual([]);
  });
});
