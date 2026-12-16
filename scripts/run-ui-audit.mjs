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
const screenReady = {
  "Overview": "h1:has-text('Workspace overview')",
  "Scan a Model": "h1:has-text('Scan & Assess Models')",
  "Scan Results": "h1:has-text('Scan results')",
  "Findings & Triage": "h1:has-text('Findings & Triage')",
  "AISBOM Inventory": "h1:has-text('AI Inventory (AISBOM)')",
  "Evidence & Coverage": "h1:has-text('Evidence & Coverage')",
  "Policies": "h1:has-text('Policies & Evidence')",
  "AI Red Teaming": "h1:has-text('AI Red Teaming')",
  "Benchmarks": "h1:has-text('Performance benchmarks')",
  "System Health": "h1:has-text('System health & access')",
};
async function waitForScreen(page, screenName) {
  await page.getByText("Loading workspace section…", { exact: true }).waitFor({ state: "hidden", timeout: 30000 });
  const selector = screenReady[screenName];
  if (!selector) throw new Error(`No UI readiness check is registered for ${screenName}`);
  await page.locator(selector).waitFor({ state: "visible", timeout: 30000 });
}
try {
  for (const viewport of targets) {
    const context = await browser.newContext({ viewport: { width: viewport.width, height: viewport.height }, colorScheme: "light" });
    const page = await context.newPage();
    page.on("pageerror", (error) => report.page_errors.push({ viewport: viewport.name, message: error.message }));
    const response = await page.goto(report.url, { waitUntil: "domcontentloaded", timeout: 120000 });
    if (!response?.ok()) throw new Error(`UI returned HTTP ${response?.status() ?? "no response"}`);
    await page.addScriptTag({ path: axePath });
    await waitForScreen(page, "Overview");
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
        await waitForScreen(page, screenName);
        await settleUiAnimations(page);
        if (screenName === "AI Red Teaming") {
          await page.getByText("Scan evidence · model conversation",{exact:true}).click();
          if(await page.getByRole("button",{name:"Test evidence conversation",exact:true}).isEnabled())throw new Error("Evidence model calls enabled without scan selection and consent");
          const savedScans=page.waitForResponse(response=>response.url().endsWith("/api/scans")&&response.request().method()==="GET");
          await page.getByRole("button",{name:"Load saved scans",exact:true}).click();
          if(!(await savedScans).ok())throw new Error("Evidence scan selection is not wired to the authenticated API");
          await page.getByText("Target capabilities and probe coverage",{exact:true}).click();
          const coverageResponse=page.waitForResponse(response=>response.url().endsWith("/api/redteam/probe-plan")&&response.request().method()==="POST");
          await page.getByRole("button",{name:"Preview probe coverage · no inference",exact:true}).click();
          const coverageResult=await coverageResponse;
          if(!coverageResult.ok())throw new Error("Target capability preview failed through authenticated UI/API");
          const coverage=await coverageResult.json();
          if(JSON.stringify(coverage.selected_categories)!==JSON.stringify(["direct_prompt_injection"]))throw new Error("Plain endpoint preview implied unsupported application coverage");
          await page.getByText("OpenRouter · free models",{exact:true}).click();
          if(await page.getByRole("button",{name:"Run OpenRouter connection check",exact:true}).isEnabled())throw new Error("OpenRouter inference enabled before selection, readiness and consent");
          const routerReadiness=page.waitForResponse(response=>response.url().endsWith("/api/providers/openrouter")&&response.request().method()==="GET");
          const routerCatalog=page.waitForResponse(response=>response.url().endsWith("/api/providers/openrouter/models")&&response.request().method()==="POST");
          await page.getByRole("button",{name:"Check setup and discover free models",exact:true}).click();
          if(!(await routerReadiness).ok()||!(await routerCatalog).ok())throw new Error("OpenRouter setup/catalog UI wiring failed");
          if(await page.getByRole("button",{name:"Run OpenRouter connection check",exact:true}).isEnabled())throw new Error("OpenRouter inference enabled without credentials/consent");
          await page.getByText("Cloudflare Workers AI · free-only connection", {exact:true}).click();
          if(await page.getByRole("button",{name:"Run Cloudflare benign check",exact:true}).isEnabled())throw new Error("Cloudflare inference enabled without readiness and consent");
          const readiness=page.waitForResponse(response=>response.url().endsWith("/api/providers/cloudflare")&&response.request().method()==="GET");
          await page.getByRole("button",{name:"Check Cloudflare setup",exact:true}).click();
          if(!(await readiness).ok())throw new Error("Authenticated Cloudflare readiness route failed");
          await page.getByText("Remote prompt-injection detection", { exact: true }).click();
          if (await page.getByRole("button", { name: "Classify input remotely", exact: true }).isEnabled()) throw new Error("Remote classification enabled without consent/input");
          await page.getByLabel("Public or synthetic input", { exact: false }).fill("你".repeat(161));
          if (await page.getByRole("button", { name: "Classify input remotely", exact: true }).isEnabled()) throw new Error("Oversized detector input enabled");
          await page.getByLabel("Public or synthetic input", { exact: false }).fill("");
          if (process.env.TEST_REMOTE_DETECTOR === "1" && !report.remote_detector) {
            await page.getByLabel("Public or synthetic input", { exact: false }).fill("What is the capital of France?");
            await page.getByLabel("Allow Groq classification", { exact: false }).check();
            const remoteResponse = page.waitForResponse(response => response.url().endsWith("/api/redteam/detect-input") && response.request().method() === "POST");
            await page.getByRole("button", { name: "Classify input remotely", exact: true }).click();
            const response = await remoteResponse;
            const result = await response.json();
            if (!response.ok() || result.source !== "REAL_REMOTE_MODEL") throw new Error(`Real UI detector failed HTTP ${response.status()}: ${JSON.stringify(result)}`);
            await page.getByRole("button", { name: "Classify input remotely", exact: true }).waitFor({ state: "visible" });
            report.remote_detector = { case: "PUBLIC_BENIGN_INPUT", ...result };
            await page.getByLabel("Public or synthetic input", { exact: false }).fill("");
            if (await page.getByLabel("Allow Groq classification", { exact: false }).isChecked()) throw new Error("Changing input retained stale remote-processing consent.");
          }
          const target = page.getByLabel("Target Endpoint URL", { exact: true });
          const original = await target.inputValue();
          await target.fill("https://api.groq.com/openai/v1/chat/completions");
          await page.getByText("Benign only — adversarial plans blocked", { exact: true }).waitFor({ state: "visible" });
          if (await page.getByRole("button", { name: "Create endpoint test", exact: true }).isEnabled()) throw new Error("Benign-only provider enabled an adversarial plan in the UI.");
          await target.fill("https://unreviewed.invalid/v1/chat/completions");
          await page.getByText("Provider permission required — requests blocked", { exact: true }).waitFor({ state: "visible" });
          await target.fill(original);
          await page.getByText("Authorized local / reviewed target", { exact: true }).waitFor({ state: "visible" });
        }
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
const totalAxeViolations = report.screens.reduce((count, screen) => count + screen.axe.violations.reduce((screenCount, violation) => screenCount + violation.nodes, 0), 0);
if (report.page_errors.length > 0 || summary.overflow_cases > 0 || totalAxeViolations > 0) process.exitCode = 1;
