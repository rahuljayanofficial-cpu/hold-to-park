// Hold to Park: check the phone page in a real browser (Microsoft Edge via Playwright, headless,
// throwaway profile). It opens the page with the pairing key in the URL fragment, holds the button
// for 2.5 s, lets go, and prints the car's published state before and after.
// Needs playwright-core (npm install playwright-core). Usage: node page_check.mjs KEYFILE OUTDIR [URL]
import { chromium } from "playwright-core";
import fs from "node:fs";

const [keyFile, outDir, url = "http://127.0.0.1:4140/"] = process.argv.slice(2);
const key = fs.readFileSync(keyFile, "utf8").trim();
const browser = await chromium.launch({ channel: "msedge", headless: true });
const page = await (await browser.newContext({ viewport: { width: 1360, height: 760 } })).newPage();
const state = async () => (await page.request.get(url + "state")).json();
await page.goto(url + "#k=" + key);
await page.waitForSelector("#hold:not([disabled])", { timeout: 10000 });
const before = await state();
const b = await page.locator("#hold").boundingBox();
await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
await page.mouse.down();
await page.waitForTimeout(2500);
await page.screenshot({ path: `${outDir}/page_holding.png` });
const mid = await state();
await page.mouse.up();
await page.waitForTimeout(1500);
await page.screenshot({ path: `${outDir}/page_released.png` });
const after = await state();
const pick = s => ({ x: s.x, v: s.v, state: s.state, grants: s.grants, brakes: s.brakes, margin: s.margin,
                     brake_to_stop: s.brake_to_stop, stop_dist: s.stop_dist });
console.log(JSON.stringify({ before: pick(before), holding: pick(mid), after: pick(after) }, null, 1));
await browser.close();
