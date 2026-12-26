#!/usr/bin/env node
// A Nuclei scan the host challenged must be reported as incomplete, never as passed. Run with:
//   node scripts/__tests__/normalize-nuclei-blocked.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "normalize-and-submit.mjs");

function run(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "nuclei-blocked-"));
  for (const [name, body] of Object.entries(files)) writeFileSync(path.join(dir, name), body);
  const { MC_SECURITY_URL: _u, MISSION_CONTROL_SECURITY_TOKEN: _t, ...env } = process.env; // never submit
  execFileSync("node", [SCRIPT], {
    env: { ...env, REPORTS_DIR: dir, MC_APPLICATION_ID: "test-app", SCAN_URL: "https://app.example.com" },
    stdio: "pipe",
  });
  const p = JSON.parse(readFileSync(path.join(dir, "normalized-payload.json"), "utf8"));
  return {
    status: p.scanner_results.find((r) => r.scanner === "nuclei")?.status,
    blocked: p.findings.filter((f) => f.metadata?.kind === "blocked-scan").length,
    missing: p.findings.filter((f) => f.metadata?.kind === "missing-control" && f.metadata.scanner === "nuclei").length,
    nuclei: p.findings.filter((f) => f.scanner === "nuclei").length,
  };
}
const hit = JSON.stringify({ "template-id": "t1", "matched-at": "https://app.example.com", info: { name: "T", severity: "info" } });

assert.deepEqual(run({ "nuclei.jsonl": "" }), { status: "passed", blocked: 0, missing: 0, nuclei: 0 });
assert.deepEqual(run({ "nuclei.jsonl": hit }), { status: "findings", blocked: 0, missing: 0, nuclei: 1 });
assert.deepEqual(run({ "nuclei.jsonl": hit, "nuclei.blocked": "blocked" }), { status: "failed", blocked: 1, missing: 0, nuclei: 1 });
assert.deepEqual(run({ "nuclei.blocked": "blocked" }), { status: "failed", blocked: 1, missing: 0, nuclei: 0 });
assert.deepEqual(run({}), { status: "failed", blocked: 0, missing: 1, nuclei: 0 });
console.log("5 passed");
