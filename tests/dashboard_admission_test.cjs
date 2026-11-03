"use strict";
const assert = require("node:assert/strict");
const {chromium} = require("/bench/node_modules/playwright");
const [base] = process.argv.slice(2);
(async () => {
  const browser = await chromium.launch();
  try {
    for (const [locale, heading] of [["en", "Admission rejections"], ["ja", "受け入れ拒否"], ["es", "Rechazos de admisión"]]) {
      const context = await browser.newContext({locale});
      const page = await context.newPage();
      const errors = [];
      page.on("pageerror", error => errors.push(String(error)));
      await page.goto(base + "/#token=" + "b".repeat(64));
      await page.locator("#admission-events tr").waitFor();
      assert.equal(await page.locator("#admission-panel h2").textContent(), heading);
      assert.equal(await page.locator("#admission-limits tr").count(), 12);
      assert.equal(await page.locator("#admission-reasons tr").count(), 18);
      assert.match(await page.locator("#admission-events").textContent(), /192\.0\.2\.1/);
      await page.locator("#mask").click();
      assert.match(await page.locator("#admission-events").textContent(), /192\.0\.x\.x/);
      assert.doesNotMatch(await page.locator("#admission-events").textContent(), /192\.0\.2\.1/);
      await page.locator("#admission-client-filter").fill("192.0.2.1");
      assert.equal(await page.locator("#admission-events tr").count(), 0);
      await page.locator("#admission-client-filter").fill("192.0.x.x");
      assert.equal(await page.locator("#admission-events tr").count(), 1);
      await page.locator("#admission-reason-filter").selectOption("protected_global_rate");
      assert.equal(await page.locator("#admission-events tr").count(), 0);
      await page.locator("#admission-reason-filter").selectOption("protected_client_rate");
      assert.equal(await page.locator("#admission-events tr").count(), 1);
      assert.deepEqual(errors, []);
      await context.close();
    }
    console.log("Admission dashboard localization, masking and filters passed");
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
