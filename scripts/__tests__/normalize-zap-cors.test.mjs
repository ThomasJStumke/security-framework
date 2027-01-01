#!/usr/bin/env node
// Access-Control-Allow-Origin: * on static files keeps one identity across builds, without ever hiding
// the same header on a page or API route. Run with:
//   node scripts/__tests__/normalize-zap-cors.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "normalize-and-submit.mjs");
const SITE = "https://app.example.com";

function run(pluginid, uris, site = SITE) {
  const dir = mkdtempSync(path.join(tmpdir(), "zap-cors-"));
  const instances = uris.map((u) => ({ uri: site + u, evidence: `evidence ${u}` }));
  const alert = { pluginid, alert: "A", riskcode: "2", instances };
  const host = new URL(site).hostname;
  writeFileSync(path.join(dir, "zap-baseline.json"), JSON.stringify({ site: [{ "@name": site, "@host": host, alerts: [alert] }] }));
  const { MC_SECURITY_URL: _u, MISSION_CONTROL_SECURITY_TOKEN: _t, ...env } = process.env; // never submit
  execFileSync("node", [SCRIPT], { env: { ...env, REPORTS_DIR: dir, MC_APPLICATION_ID: "test-app", SCAN_URL: site }, stdio: "pipe" });
  const p = JSON.parse(readFileSync(path.join(dir, "normalized-payload.json"), "utf8"));
  const f = p.findings.filter((x) => x.scanner === "zap");
  assert.equal(f.length, 1);
  return f[0];
}
const CORS = "10098";

// a new build, or another file listed first: the same finding
const first = run(CORS, ["/assets/index-BMJB-2cX.js", "/favicon.ico"]);
assert.equal(first.fingerprint, run(CORS, ["/assets/rolldown-runtime-Dl_DZoUm.js"]).fingerprint);
assert.equal(first.endpoint, `${SITE}/assets/index-BMJB-2cX.js`);
// robots.txt and the web app manifest are public files too
assert.equal(first.fingerprint, run(CORS, ["/robots.txt", "/manifest.webmanifest"]).fingerprint);
// another site is another finding
assert.notEqual(first.fingerprint, run(CORS, ["/favicon.ico"], "https://other.example.com").fingerprint);
// an API route or page is never folded into it, wherever it is in the list
for (const route of ["/api/people", "/auth", "/api/export.json", "/"]) {
  const f = run(CORS, ["/robots.txt", "/assets/index-BMJB-2cX.js", route]);
  assert.notEqual(f.fingerprint, first.fingerprint);
  assert.equal(f.endpoint, SITE + route);
  assert.equal(f.evidence, `evidence ${route}`);
}
// other rules still go by the exact address (a vulnerable library in a new file is a new finding)
assert.notEqual(run("10003", ["/assets/a-11111111.js"]).fingerprint, run("10003", ["/assets/a-22222222.js"]).fingerprint);
console.log("passed");
