import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "../.tools/ui-qa/node_modules/playwright/index.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const runDir = path.resolve(root, process.env.EVIDENCE_RUN_DIR || "evidence/runs/current/ui");
if (!runDir.startsWith(`${root}${path.sep}`)) throw new Error("UI evidence directory must stay inside the workspace.");
const instanceUrl = process.env.TEST_INSTANCE_URL;
if (!instanceUrl) throw new Error("TEST_INSTANCE_URL is required; run this audit through npm run test:instance -- --ui-audit.");
const parsedInstanceUrl = new URL(instanceUrl);
if (parsedInstanceUrl.protocol !== "http:" || !["127.0.0.1", "localhost", "[::1]"].includes(parsedInstanceUrl.hostname)) {
  throw new Error("UI audit only accepts a loopback URL from the isolated test-instance harness.");
}
fs.mkdirSync(runDir, { recursive: true });
const axePath = path.join(root, ".tools/ui-qa/node_modules/axe-core/axe.min.js");
const targets = [
  { name: "desktop", width: 1440, height: 900 },
  { name: "tablet", width: 820, height: 1180 },
];
const report = {
  evidence_class: "REAL_TOOL",
  tested_system_class: "REAL_APP",
  url: `${instanceUrl.replace(/\/$/, "")}/`,
  browser: "Playwright Chromium headless",
  targets,
  screens: [],
  page_errors: [],
};
const browser = await chromium.launch({ headless: true });
async function settleUiAnimations(page) {
  await page.evaluate(async () => {
    const animations = document.querySelector("main")?.getAnimations({ subtree: true }) ?? [];
    await Promise.all(animations
      .filter((animation) => animation.playState === "running" && animation.effect?.getTiming().iterations !== Infinity)
      .map((animation) => animation.finished.catch(() => undefined)));
  });
}
try {
  for (const viewport of targets) {
    const context = await browser.newContext({ viewport: { width: viewport.width, height: viewport.height }, colorScheme: "light" });
    const page = await context.newPage();
    page.on("pageerror", (error) => report.page_errors.push({ viewport: viewport.name, message: error.message }));
    const response = await page.goto(report.url, { waitUntil: "domcontentloaded", timeout: 120000 });
    if (!response?.ok()) throw new Error(`UI returned HTTP ${response?.status() ?? "no response"}`);
    await page.addScriptTag({ path: axePath });
    await page.locator('[aria-label="Security posture score"]').waitFor({ state: "visible", timeout: 90000 });
    if (!process.env.TEST_INSTANCE_USERNAME || !process.env.TEST_INSTANCE_PASSWORD) {
      throw new Error("Fresh test-instance credentials are required to exercise the authenticated UI.");
    }
    await page.getByRole("button", { name: "Sign In", exact: true }).click();
    await page.locator('input[type="text"]').fill(process.env.TEST_INSTANCE_USERNAME);
    await page.locator('input[type="password"]').fill(process.env.TEST_INSTANCE_PASSWORD);
    await page.getByRole("button", { name: "Sign In", exact: true }).last().click();
    await page.getByText(`${process.env.TEST_INSTANCE_USERNAME} · admin`, { exact: true }).waitFor({ state: "visible", timeout: 15000 });
    await settleUiAnimations(page);
    await page.locator("main").waitFor({ state: "visible", timeout: 20000 });
    const nav = page.locator('nav[aria-label="Primary navigation"] button');
    const screenNames = await nav.evaluateAll((buttons) => buttons.map((button) =>
      button.getAttribute("aria-label") || button.getAttribute("title") || button.textContent?.trim() || "",
    ));
    if (screenNames.length !== 10 || screenNames.some((name) => !name) || new Set(screenNames).size !== 10) {
      throw new Error(`Expected 10 uniquely labeled screen navigation items, found ${JSON.stringify(screenNames)}`);
    }
    for (const theme of ["light", "dark"]) {
      if (theme === "dark") await page.getByRole("button", { name: "Toggle color appearance" }).click();
      for (let i = 0; i < screenNames.length; i++) {
        const screenName = screenNames[i].trim();
        if (await nav.nth(i).isVisible()) await nav.nth(i).click();
        else await page.getByLabel("Select console screen").selectOption({ label: screenName });
        await page.locator("main").waitFor({ state: "visible" });
        await settleUiAnimations(page);
        const slug = screenName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
        const screenshotPath = path.join(runDir, `${theme}-${viewport.name}-${slug}.png`);
        const screenshot = await page.screenshot({ path: screenshotPath, fullPage: true });
        const measurements = await page.evaluate(() => ({
          viewport_width: window.innerWidth,
          document_width: document.documentElement.scrollWidth,
          body_width: document.body.scrollWidth,
          main_height: document.querySelector("main")?.scrollHeight ?? 0,
          body_text_length: document.body.innerText.length,
          first_main_paragraph: (() => { const e = document.querySelector("main p"); const s = e ? getComputedStyle(e) : null; return e && s ? { color: s.color, background: s.backgroundColor, secondary_token: getComputedStyle(document.documentElement).getPropertyValue("--text-secondary").trim(), muted_token: getComputedStyle(document.documentElement).getPropertyValue("--text-muted").trim() } : null; })(),
          active_screen: document.querySelector('nav button[aria-current="page"]')?.innerText.trim() ?? document.querySelector('select[aria-label="Select console screen"]')?.value ?? null,
          theme_dark: document.documentElement.classList.contains("dark"),
        }));
        const a11y = await page.evaluate(async () => {
          const results = await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] } });
          return { violations: results.violations.map((v) => ({ id: v.id, impact: v.impact, description: v.description, nodes: v.nodes.length, samples: v.nodes.slice(0, 3).map((n) => ({ target: n.target, html: n.html.slice(0, 400), failure_summary: n.failureSummary })) })), passes: results.passes.length, incomplete: results.incomplete.length };
        });
        report.screens.push({ theme, viewport: viewport.name, screen: screenName, screenshot: path.relative(root, screenshotPath), screenshot_sha256: crypto.createHash("sha256").update(screenshot).digest("hex"), overflow_x: measurements.document_width > measurements.viewport_width, ...measurements, axe: a11y });
      }
    }
    await context.close();
  }
} finally {
  await browser.close();
}
const reportPath = path.join(runDir, "ui-audit.json");
fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n");
const summary = {
  evidence_class: report.evidence_class,
  browser_version: browser.version(),
  screens_captured: report.screens.length,
  page_errors: report.page_errors.length,
  overflow_cases: report.screens.filter((s) => s.overflow_x).length,
  axe_violations_by_impact: report.screens.flatMap((s) => s.axe.violations).reduce((acc, v) => ({ ...acc, [v.impact]: (acc[v.impact] || 0) + v.nodes }), {}),
  report: path.relative(root, reportPath),
};
console.log(JSON.stringify(summary, null, 2));
if (report.page_errors.length > 0) process.exitCode = 1;
