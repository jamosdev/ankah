"use strict";
const fs = require("node:fs");
const {chromium} = require("playwright");
const [raw] = process.argv.slice(2);
const options = JSON.parse(raw);
const result = {...options, accepted: false, continuation: false, errors: [], responses: [], trace: []};
const now = () => Number(process.hrtime.bigint()) / 1e6;
(async () => {
  let browser, context, page, firstAt;
  try {
    browser = await chromium.launch({args: ["--no-proxy-server", "--host-resolver-rules=MAP *.test 127.0.0.1"]});
    result.browser = browser.version();
    result.cgroup_cpu_max = fs.readFileSync("/sys/fs/cgroup/cpu.max", "utf8").trim();
    context = await browser.newContext({ignoreHTTPSErrors: true});
    await context.exposeBinding("labTrace", (_, event) => {
      result.trace.push({...event, at_ms: now()});
      if (event.type === "challenge-issued") {
        result.difficulty = event.difficulty;
        result.challenge_age_at_response_s = result.challenge_received_wall_ms / 1000 - event.issued;
      }
    });
    await context.addInitScript(({mode}) => {
      const trace = event => window.labTrace({...event, browser_ms: performance.now()});
      const observer = new MutationObserver(() => {
        const challenge = document.body?.dataset.challenge;
        if (!challenge) return;
        const [, issued, difficulty] = challenge.split(".");
        trace({type: "challenge-issued", issued: Number(issued), difficulty: Number(difficulty)});
        observer.disconnect();
      });
      observer.observe(document, {childList: true, subtree: true});
      const OriginalWorker = window.Worker;
      if (mode === "webcrypto" || mode === "worker-unavailable") window.Worker = undefined;
      else if (mode === "missing-webassembly") window.WebAssembly = undefined;
      else window.Worker = class extends OriginalWorker {
        constructor(...args) {
          super(...args);
          trace({type: "worker-created"});
          this.addEventListener("message", ({data}) => {
            if (data.type === "ready" || data.type === "solution" || data.type === "error")
              trace({type: "worker-" + data.type, guesses: data.guesses});
          });
        }
        terminate() { trace({type: "worker-terminated"}); return super.terminate(); }
      };
      const digest = crypto.subtle.digest.bind(crypto.subtle);
      let seen = false;
      crypto.subtle.digest = (...args) => {
        if (!seen) { seen = true; trace({type: "webcrypto-started"}); }
        return digest(...args);
      };
    }, {mode: options.mode});
    if (options.mode === "worker-startup-timeout")
      await context.route("**/pow-worker.js", route => route.fulfill({contentType: "application/javascript", body: "self.onmessage = () => {};"}));
    page = await context.newPage();
    page.on("pageerror", error => result.errors.push(String(error)));
    const origin = `https://submit.test:${options.port}`;
    if (options.mode === "stale-proof") {
      await context.route("**/challenge.js", route => route.abort());
      await page.goto(origin + "/ankah/unlock", {waitUntil: "domcontentloaded"});
      result.stale_status = await page.evaluate(async (stale) => {
        const response = await fetch(`/ankah/open?challenge=${encodeURIComponent(stale.challenge)}&answer=${stale.answer}`, {method: "POST"});
        return response.status;
      }, options.stale);
      if (result.stale_status !== 403) throw new Error("Stale fixture proof was accepted");
      await context.unroute("**/challenge.js");
      await context.clearCookies();
    }
    let acceptResolve;
    const continued = new Promise(resolve => { acceptResolve = resolve; });
    page.on("response", response => {
      const url = new URL(response.url());
      if (response.status() === 428 && response.request().isNavigationRequest() && !firstAt) {
        firstAt = now();
        result.challenge_received_wall_ms = Date.now();
      }
      if (url.pathname.startsWith("/ankah/answer/") && response.status() === 200) {
        result.accepted = true;
        result.accepted_proof_ms = now() - firstAt;
      }
      if (response.request().isNavigationRequest() && url.pathname === "/" && response.status() === 200 && result.accepted) {
        result.continuation = true;
        result.continuation_status = response.status();
        result.continuation_ms = now() - firstAt;
        acceptResolve();
      }
      if (response.status() >= 400) result.responses.push({status: response.status(), path: url.pathname, headers: response.headers()});
    });
    await page.goto(origin + "/", {waitUntil: "commit", timeout: 30000});
    let timeout;
    try {
      await Promise.race([continued, new Promise((_, reject) => {
        timeout = setTimeout(() => reject(new Error("Trial timeout")), options.timeout_ms);
      })]);
    } finally { clearTimeout(timeout); }
    if (result.difficulty !== 18) throw new Error("Fixture difficulty was not 18");
    result.challenge_age_at_acceptance_s = result.challenge_age_at_response_s + result.accepted_proof_ms / 1000;
    const types = result.trace.map(item => item.type);
    if (options.mode === "wasm-worker" && (!types.includes("worker-solution") || types.includes("webcrypto-started")))
      throw new Error("Shipped WebAssembly worker did not solve the challenge");
    if (["webcrypto", "worker-unavailable", "missing-webassembly", "worker-startup-timeout"].includes(options.mode) && !types.includes("webcrypto-started"))
      throw new Error("WebCrypto fallback was not exercised");
    if (options.mode === "worker-startup-timeout") {
      const created = result.trace.find(item => item.type === "worker-created");
      const terminated = result.trace.find(item => item.type === "worker-terminated");
      result.worker_startup_wait_ms = terminated.browser_ms - created.browser_ms;
      if (result.worker_startup_wait_ms < 4900 || types.includes("worker-ready"))
        throw new Error("Five-second worker startup timeout was not exercised");
    }
    result.success = true;
  } catch (error) {
    result.success = false;
    result.failure = String(error);
    result.timeout = /timeout/i.test(String(error));
    if (page) {
      result.progress = await page.locator("#progress").textContent({timeout: 1000}).catch(() => "");
      result.final_url = page.url();
      await page.screenshot({path: "/output/first-failure.png"}).catch(() => {});
    }
  } finally {
    if (context) await context.close();
    if (browser) await browser.close();
    process.stdout.write(JSON.stringify(result) + "\n");
  }
})();
