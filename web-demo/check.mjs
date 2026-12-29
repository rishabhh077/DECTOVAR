#!/usr/bin/env node
/**
 * Browser test of the built demo: node web-demo/check.mjs [url] [screenshot folder]
 * Plays the attack as a visitor would, opens every page at desktop and phone width, and fails on any script error,
 * failed request, request to another host, or sideways scrolling.
 */
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const { chromium } = createRequire(join(root, "frontend", "package.json"))("playwright-core");
const base = (process.argv[2] ?? "http://127.0.0.1:4173/DECTOVAR/demo/").replace(/\/?$/, "/");
const shots = process.argv[3];
const problems = [];
const ok = (what, pass, detail = "") => {
  console.log(`${pass ? "PASS" : "FAIL"}  ${what}${detail ? `  (${detail})` : ""}`);
  if (!pass) problems.push(what);
};

const browser = await chromium.launch();
async function open(width, height) {
  const ctx = await browser.newContext({ viewport: { width, height }, acceptDownloads: true, isMobile: width < 600, hasTouch: width < 600 });
  const page = await ctx.newPage();
  page.noise = [];
  page.on("console", (m) => m.type() === "error" && page.noise.push(`console: ${m.text()}`));
  page.on("pageerror", (e) => page.noise.push(`error: ${e.message}`));
  page.on("response", (r) => r.status() >= 400 && page.noise.push(`${r.status()} ${r.url()}`));
  page.on("request", (r) => /^(https?|wss?):/.test(r.url()) && new URL(r.url()).host !== new URL(base).host && page.noise.push(`other host: ${r.url()}`));
  return page;
}
const text = (page) => page.locator("main").innerText();
const shot = (page, name) => (shots ? page.screenshot({ path: join(shots, `${name}.png`) }) : null);

async function journey() {
  const page = await open(1440, 900);
  await page.goto(base);
  await page.waitForURL("**/command/**");
  await page.getByTestId("demo-banner").waitFor();
  ok("opens on the Command Centre without signing in", true);
  await page.getByRole("link", { name: "Play the attack" }).click();
  await page.waitForURL("**/live/**");
  await page.getByRole("button", { name: "Start run" }).click();
  await page.getByTestId("active-run").waitFor({ timeout: 8000 });
  const t0 = Date.now();
  await page.waitForTimeout(6000);
  await shot(page, "live-during");
  ok("the label says it is a recording", (await page.getByTestId("connection-status").innerText()).includes("Playing recording"));
  await page.getByTestId("active-run").waitFor({ state: "detached", timeout: 30000 });
  ok("the attack plays to the end", true, `${Math.round((Date.now() - t0) / 1000)} s`);
  await shot(page, "live-after");
  await page.getByRole("link", { name: /Successful SSH login/ }).first().click();
  await page.waitForURL("**/alerts/**");
  await page.getByRole("heading", { level: 1 }).waitFor();
  ok("the critical alert opens with its evidence", /critical/i.test(await text(page)) && /threshold/i.test(await text(page)));
  await shot(page, "alert");
  await page.getByRole("button", { name: /Change status/ }).click();
  await page.getByText("Acknowledged", { exact: true }).first().click();
  await page.getByText("recorded demo, so changes aren't saved").first().waitFor({ timeout: 4000 });
  ok("a change is refused with an explanation", true);
  await page.getByRole("link", { name: /INC-0004/ }).first().click();
  await page.waitForURL("**/incidents/*-*/**");
  await page.getByRole("button", { name: "Create report" }).waitFor();
  ok("its incident opens", /INC-0004/.test(await text(page)));
  await shot(page, "incident");
  await page.getByRole("button", { name: "Create report" }).click();
  await page.waitForURL("**/reports/*-*/**");
  await page.getByRole("button", { name: /PDF/ }).first().waitFor();
  await shot(page, "report");
  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: /PDF/ }).first().click()]);
  const chunks = [];
  for await (const c of await file.createReadStream()) chunks.push(c);
  const pdf = Buffer.concat(chunks);
  ok("a report is created and downloads as PDF", pdf.subarray(0, 5).toString() === "%PDF-", `${pdf.length} bytes`);
  await page.reload();
  await page.getByRole("button", { name: /PDF/ }).first().waitFor();
  ok("the page survives a reload", true);
  await page.goto(`${base}live/`);
  await page.getByRole("button", { name: "Start run" }).click();
  await page.getByTestId("active-run").waitFor({ timeout: 8000 });
  ok("the attack can be played again", true);
  await page.getByRole("button", { name: /Account:/ }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await page.getByRole("button", { name: "Open the demo again" }).click();
  await page.waitForURL("**/command/**");
  await page.getByTestId("demo-banner").waitFor();
  ok("leaving and coming back works, with no password field", true);
  ok("no errors and no other hosts during the journey", page.noise.length === 0, page.noise.slice(0, 5).join(" | "));
}

const PAGES = ["command", "live", "incidents", "incidents?view=alerts", "network", "intel", "analysis", "response", "reports", "settings", "profile", "login"];
async function everyPage(label, width, height) {
  const page = await open(width, height);
  for (const p of PAGES) {
    const [path, qs] = p.split("?");
    await page.goto(`${base}${path}/${qs ? `?${qs}` : ""}`);
    await page.getByRole("heading", { level: 1 }).first().waitFor();
    await page.waitForLoadState("networkidle");
    await page.waitForTimeout(500);
    const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    const body = await text(page);
    const bad = /couldn't be loaded|can't be reached|isn't part of the recording|Something went wrong/i.exec(body);
    ok(`${label} ${p}`, wide <= 0 && !bad && page.noise.length === 0, [wide > 0 && `${wide}px too wide`, bad?.[0], ...page.noise.splice(0)].filter(Boolean).slice(0, 3).join(" | "));
    await shot(page, `${label}-${p.replace("?", "-")}`);
  }
}

const only = process.env.ONLY;
const parts = { journey, desktop: () => everyPage("desktop", 1440, 900), phone: () => everyPage("phone", 390, 844) };
try {
  await Promise.all(Object.keys(parts).filter((k) => !only || k === only).map((k) => parts[k]()).map((p) => p.catch((e) => ok("test step", false, e.message.split("\n")[0]))));
} finally {
  await browser.close();
}
console.log(problems.length ? `${problems.length} problem(s)` : "all checks passed");
process.exit(problems.length ? 1 : 0);
