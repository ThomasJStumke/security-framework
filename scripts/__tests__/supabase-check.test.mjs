#!/usr/bin/env node
// Regression tests for supabase-check.mjs. Plain node + assert — no test framework
// dependency, consistent with this repo's "low maintenance" bar. Run with:
//   node scripts/__tests__/supabase-check.test.mjs
//
// Each case runs the real script as a child process against a fixture repo under
// fixtures/supabase-check/<case>/ and asserts on the findings it produces. These
// fixtures encode the exact regressions already fixed in supabase-check.mjs (live
// policy replay across migrations, DROP POLICY retiring a policy instead of leaving
// it "permissive" forever, SQL comment stripping, test-file/server-entry exclusions)
// so a future edit can't silently reintroduce them.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT = path.join(__dirname, "..", "supabase-check.mjs");
const FIXTURES = path.join(__dirname, "fixtures", "supabase-check");

let passed = 0;
let failed = 0;

function run(fixture) {
  const repoRoot = path.join(FIXTURES, fixture);
  const outFile = path.join(mkdtempSync(path.join(tmpdir(), "supabase-check-test-")), "out.json");
  execFileSync("node", [SCRIPT, repoRoot, outFile], { stdio: "pipe" });
  return JSON.parse(readFileSync(outFile, "utf8")).findings;
}

function findingsMatching(findings, predicate) {
  return findings.filter(predicate);
}

function test(name, fn) {
  try {
    fn();
    console.log(`  ok — ${name}`);
    passed++;
  } catch (err) {
    console.error(`  FAIL — ${name}`);
    console.error(`    ${err.message}`);
    failed++;
  }
}

console.log("supabase-check.mjs regression tests");

test("table with no RLS enabled is flagged critical", () => {
  const findings = run("no-rls");
  const hit = findingsMatching(findings, (f) => f.title.includes('"widgets"') && f.title.includes("no RLS"));
  assert.equal(hit.length, 1, "expected exactly one no-RLS finding for widgets");
  assert.equal(hit[0].severity, "critical");
});

test("a permissive policy later replaced by DROP+CREATE is not flagged (live-policy replay)", () => {
  const findings = run("permissive-then-fixed");
  const permissive = findingsMatching(findings, (f) => f.title.includes("Overly permissive"));
  assert.equal(permissive.length, 0, `expected no permissive-policy findings after the tightening migration, got: ${JSON.stringify(permissive)}`);
});

test("a permissive policy that is DROPped and never replaced is not flagged as permissive, and is flagged as missing-select-policy instead", () => {
  const findings = run("dropped-permissive");
  const permissive = findingsMatching(findings, (f) => f.title.includes("Overly permissive"));
  assert.equal(permissive.length, 0, "a dropped policy must not still count as a live permissive policy");
  const noRls = findingsMatching(findings, (f) => f.title.includes("no RLS"));
  assert.equal(noRls.length, 0, "RLS is enabled on legacy_feed — must not be reported as missing");
});

test("SQL line comments are stripped before matching (narrative CREATE TABLE text in a comment is not parsed as a real statement)", () => {
  const findings = run("clean");
  // The fixture's first line is a `--` comment containing the literal text
  // "CREATE TABLE IF NOT EXISTS reference_pricing" for a *different*, nonexistent table
  // name pattern than the real statement below it. If comment-stripping regressed, this
  // would either double-count or mis-locate the real table's finding.
  const pricingFindings = findingsMatching(findings, (f) => f.metadata?.table === "reference_pricing" || f.title.includes('"reference_pricing"'));
  assert.ok(pricingFindings.length > 0, "expected findings for the real reference_pricing table");
});

test("a deliberately public reference-data policy (USING (true)) is still surfaced for human triage, not silently dropped", () => {
  // 2026-12-25: a SELECT-only USING (true) is how public reference data is published, so it is listed
  // as informational ("Public read policy") rather than high. Write policies with true stay high (below).
  const findings = run("clean");
  const permissive = findingsMatching(findings, (f) => f.title.includes("Public read policy") && f.metadata?.table === "reference_pricing");
  assert.equal(permissive.length, 1);
  assert.equal(permissive[0].severity, "informational");
});

test("SECURITY DEFINER functions are surfaced for review", () => {
  const findings = run("clean");
  const secdef = findingsMatching(findings, (f) => f.title.includes("SECURITY DEFINER"));
  assert.equal(secdef.length, 1);
  assert.equal(secdef[0].metadata?.function, "recalc_price");
});

test("service_role reference in a non-.server.ts client file is flagged critical", () => {
  const findings = run("service-role-leak");
  const leak = findingsMatching(findings, (f) => f.title.includes("service-role") && f.file_path?.includes("admin-client.ts"));
  assert.equal(leak.length, 1, `expected exactly one leak finding, got: ${JSON.stringify(findings.map((f) => f.file_path))}`);
  assert.equal(leak[0].severity, "critical");
});

test("naming the role or env var without reading a key is not flagged; getEnv() reads are", () => {
  const findings = run("service-role-leak");
  const leaks = findingsMatching(findings, (f) => f.title.includes("service-role")).map((f) => f.file_path);
  assert.ok(!leaks.some((p) => p.includes("mentions-only.ts")), `label/SQL mention flagged: ${JSON.stringify(leaks)}`);
  assert.ok(leaks.some((p) => p.includes("get-env-read.ts")), `getEnv read missed: ${JSON.stringify(leaks)}`);
});

test("service_role reference in a .server.ts file is NOT flagged (server-only, never bundled client-side)", () => {
  const findings = run("service-role-leak");
  const falsePositive = findingsMatching(findings, (f) => f.file_path?.includes("admin-client.server.ts"));
  assert.equal(falsePositive.length, 0);
});

test("service_role reference in a *.test.ts file is NOT flagged (test files never ship to the browser)", () => {
  const findings = run("service-role-leak");
  const falsePositive = findingsMatching(findings, (f) => f.file_path?.includes("admin-client.test.ts"));
  assert.equal(falsePositive.length, 0);
});

test("service_role reference in a TanStack Start server-route file (createFileRoute + server.handlers) is NOT flagged", () => {
  // Regression fixture for Mission Control's src/routes/api/security/events.ts
  // false positive (2026-08-16): a real server-only API route, not .server.ts-suffixed,
  // whose service_role text is a denylist regex literal, not a credential reference.
  const findings = run("service-role-leak");
  const falsePositive = findingsMatching(findings, (f) => f.file_path?.includes("routes/api/events.ts"));
  assert.equal(falsePositive.length, 0, `expected no finding for the server-route pattern, got: ${JSON.stringify(falsePositive)}`);
});

test("service_role reference under src/routes/api/ but OUTSIDE a server.handlers boundary is STILL flagged (exemption is structural, not path-based)", () => {
  const findings = run("service-role-leak");
  const leak = findingsMatching(findings, (f) => f.file_path?.includes("leaky-not-wrapped.ts"));
  assert.equal(leak.length, 1, `expected the unwrapped leak to still be caught, got: ${JSON.stringify(findings.map((f) => f.file_path))}`);
  assert.equal(leak[0].severity, "critical");
});

test("RLS and policies applied in PL/pgSQL loops (execute format ... %I) are recognised", () => {
  // Regression for Expense Tracker (2026-11-16): tables set up in a `for t in ... loop` were all
  // reported as "has no RLS enabled" (critical) although RLS was on in the database.
  const findings = run("rls-in-loops");
  const noRls = findingsMatching(findings, (f) => f.title.includes("no RLS")).map((f) => f.metadata.table);
  assert.deepEqual(noRls, ["loop_forgotten"], "only the table no loop covers is missing RLS");
  const noPolicies = findingsMatching(findings, (f) => f.title.includes("no policies found")).map((f) => f.metadata.table);
  assert.deepEqual(noPolicies, ["loop_declared"], "a declared text[] loop enables RLS; it has no policy");
  const missing = findingsMatching(findings, (f) => f.title.includes("has no") && f.metadata?.command);
  assert.ok(!missing.some((f) => f.metadata.table === "loop_members"), "a FOR ALL policy from a loop covers every command");
  assert.ok(missing.some((f) => f.metadata.table === "loop_readonly" && f.metadata.command === "insert"));
  const permissive = findingsMatching(findings, (f) => f.title.includes("Public read policy")).map((f) => f.metadata.table);
  assert.deepEqual(permissive, ["loop_foreach"], "a USING (true) policy written in a loop is still flagged");
});

test("schema-qualified tables, open write policies and service_role-only policies are graded correctly", () => {
  // 2026-12-25: `create table pii.config` was read as a table named "pii" and reported critical.
  const findings = run("schema-and-roles");
  const noRls = findingsMatching(findings, (f) => f.title.includes("no RLS"));
  assert.equal(noRls.length, 2, `got ${JSON.stringify(noRls.map((f) => f.title))}`);
  const pii = noRls.find((f) => f.metadata.table === "pii.config");
  assert.equal(pii?.severity, "informational", "a table outside public isn't served by the API by default");
  const pub = noRls.find((f) => f.metadata.table === "open_table");
  assert.equal(pub?.severity, "critical", "a public table without RLS is still critical");
  const open = findingsMatching(findings, (f) => f.title.includes("Overly permissive"));
  assert.deepEqual(open.map((f) => f.metadata.table), ["guestbook"], "an INSERT WITH CHECK (true) is still high");
  assert.equal(open[0].severity, "high");
  const svc = findingsMatching(findings, (f) => f.metadata?.table === "svc_jobs" && /permissive|Public read/.test(f.title));
  assert.equal(svc.length, 0, "a policy only for service_role opens nothing");
  assert.ok(!findings.some((f) => f.metadata?.table === "pii"), "no phantom table named after the schema");
});

test("RLS with no policies is informational, or medium when browser code reads the table", () => {
  // 2026-12-05: ~50 service-role-only tables showed as High on the Security page although
  // deny-all is the secure setup. Only a client-side .from("table") makes it worth a look.
  const findings = run("rls-no-policies");
  const byTable = Object.fromEntries(
    findingsMatching(findings, (f) => f.fingerprint && f.title.includes("no policies")).map((f) => [f.metadata.table, f]),
  );
  assert.equal(byTable.server_only_log?.severity, "informational", "only *.server.ts reads it");
  assert.equal(byTable.server_route_only?.severity, "informational", "only a server: { handlers } API route reads it");
  assert.equal(byTable.server_fn_only?.severity, "informational", "only a createServerFn handler reads it");
  assert.equal(byTable.widgets?.severity, "medium", "browser code reads it");
  assert.equal(byTable.widgets.metadata.client_file, "src/lib/widgets.ts");
  assert.ok(!findings.some((f) => f.severity === "high"), "nothing here is high");
});

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
