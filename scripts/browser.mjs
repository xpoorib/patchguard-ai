import { chromium } from "playwright-core";
import assert from "node:assert/strict";
import { preview } from "vite";
import { sample } from "../audit.js";
const server = await preview({ preview: { host: "127.0.0.1", port: 0 } });
const url = server.resolvedUrls.local[0];
let browser;
try {
  browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
  for (const width of [1366, 390]) {
    const page = await browser.newPage({ viewport: { width, height: 900 } }),
      errors = [];
    page.setDefaultTimeout(6000);
    page.on("pageerror", (e) => errors.push(e.message));
    const click = (s) => page.click(s);
    const text = (s) => page.locator(s).textContent();
    const done = async (count) => {
      await page.waitForSelector("#progress", { state: "hidden" });
      assert.equal(await text("#total"), String(count));
    };
    await page.goto(url);
    await page.waitForSelector("details");
    await done(3);
    assert.doesNotMatch(await text("#lines"), /demo_key/);
    assert(await page.evaluate(() => document.body.scrollWidth <= innerWidth));
    await click('[data-tab="1"]');
    await click('[data-issue="2"]');
    assert.equal(
      await page.locator("details[open]").getAttribute("data-id"),
      "2",
    );
    await click('[data-level="1"]');
    await done(0);
    await click("#reset");
    await click('[data-line="0"]');
    assert.match(await text(".focused"), /redacted/);
    await click("#expand");
    await page.keyboard.press("Escape");
    await click("#refine");
    await page.selectOption("#language", "Python");
    await done(2);
    await page.selectOption("#cwe", "CWE-798");
    await done(1);
    await click("#resetFilters");
    await page.fill("#query", "credential");
    await done(1);
    await page.fill("#query", "");
    await page.selectOption('[data-review="0"]', "False positive");
    await click('[data-patch="0"]');
    assert.doesNotMatch(await text("article pre"), /demo_key/);
    await click("#approve");
    await done(2);
    await click("#undo");
    await done(3);
    assert.equal(await page.inputValue("#diff"), sample);
    await click("#history");
    await click(".entry");
    assert.match(await text("article pre"), /Finding #1/);
    await click("#back");
    await click("#forget");
    await click("#close");
    await click("#rules");
    await page.fill("#search", "798");
    assert.equal(await page.locator("#catalog details").count(), 1);
    await click("#close");
    await click("#import");
    await page.fill(
      "#incoming",
      '--- a/test\n+++ b/<img src=x>\n@@ -0,0 +1 @@\n+<svg onload="malicious()">',
    );
    await click("#accept");
    await done(0);
    assert.equal(await page.locator("#tabs img,#lines code svg").count(), 0);
    await click("#import");
    await page.setInputFiles("#file", {
      name: "review.diff",
      mimeType: "text/plain",
      buffer: Buffer.from("--- a/a\n+++ b/a\n@@ -0,0 +1 @@\n+DEBUG = True"),
    });
    await page.waitForSelector("details");
    await done(1);
    await click("#export");
    for (const ext of ["md", "json", "sarif"]) {
      const [dl] = await Promise.all([
        page.waitForEvent("download"),
        click(`[data-format="${ext}"]`),
      ]);
      assert.equal(dl.suggestedFilename(), "patchguard-audit." + ext);
    }
    await click("#close");
    await click("#edit");
    await click("#clear");
    assert(await page.isDisabled("#run"));
    assert(await page.isDisabled("#export"));
    await page.fill("#diff", "bad");
    await click("#run");
    await done(0);
    assert.match(await text(".verdict"), /Invalid diff/);
    await page.fill(
      "#diff",
      "--- a/a\n+++ b/a\n@@ -0,0 +1,350 @@\n" + "+DEBUG = True\n".repeat(350),
    );
    await click("#run");
    await done(350);
    assert.equal(await page.locator("#list details").count(), 30);
    await click('[data-page="1"]');
    await click('[data-issue="349"]');
    assert.equal(
      await page.locator("details[open]").getAttribute("data-id"),
      "349",
    );
    await click("#theme");
    await click("#privacy");
    await page.selectOption("#retain", "0");
    await click("#close");
    await click("#inventory");
    await click("#close");
    await click("#help");
    await click("#close");
    await page.evaluate(() => {
      document.querySelector("#run").click();
      document.querySelector("#stop").click();
    });
    await done(350);
    assert.deepEqual(errors, []);
    console.log(`Browser workflow passed: ${width}px`);
    await page.close();
  }
} finally {
  await browser?.close();
  await server.close();
}
