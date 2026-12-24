#!/usr/bin/env node
// Best-effort static Supabase/RLS review. Reads supabase/migrations/*.sql and src/**
// looking for the most common RLS/service-role mistakes. This is a heuristic linter,
// not a live database connection — it cannot see policies applied outside migration
// files (e.g. via the dashboard) and can misparse unusual SQL. Findings should be
// triaged by a human, not treated as ground truth. See security/CLAUDE_SECURITY_REVIEW.md.
//
// Usage: node supabase-check.mjs <repo-root> <output-file>

import { readFile, readdir } from "node:fs/promises";
import path from "node:path";

const repoRoot = process.argv[2] || ".";
const outFile = process.argv[3] || ".security-reports/supabase-check.json";

async function walk(dir, filter, out = []) {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    if (e.name === "node_modules" || e.name.startsWith(".")) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) await walk(full, filter, out);
    else if (filter(e.name)) out.push(full);
  }
  return out;
}

function fingerprint(parts) {
  const key = parts.filter(Boolean).join("|");
  let hash = 0n;
  for (const ch of Buffer.from(key, "utf8")) hash = (hash * 31n + BigInt(ch)) & 0xffffffffffffffffn;
  return hash.toString(16).padStart(16, "0");
}

// Strips `--` line comments before any SQL is regex-matched. Without this, narrative
// comment text like "...CREATE TABLE IF NOT EXISTS never actually ran..." gets misread
// as a real CREATE TABLE statement. Best-effort: doesn't account for `--` inside a
// string literal, which is rare enough in migration SQL to accept.
function stripSqlComments(sql) {
  return sql
    .split("\n")
    .map((line) => {
      const idx = line.indexOf("--");
      return idx === -1 ? line : line.slice(0, idx);
    })
    .join("\n");
}

// Many migrations apply the same RLS setup to several tables in a PL/pgSQL loop:
//   for t in select unnest(array['a', 'b']) loop
//     execute format('alter table public.%I enable row level security', t);
//     execute format($p$create policy "x" on public.%I for select using (...)$p$, t);
//   end loop;
// (also `foreach t in array array[...]` and `foreach t in array some_var`, where some_var is a
// declared `text[] := array[...]`). The plain regexes below can't see through %I, so these
// tables were reported as having no RLS at all (2026-11-16: 19 false "critical" findings on
// Expense Tracker). This writes each loop's format() statements out once per table name and
// appends them, so the normal matching sees ordinary statements. Loops whose table list can't
// be read statically (e.g. `for r in select ... from pg_tables`) are left alone.
function expandTableLoops(sql) {
  const namesIn = (text) => [...text.matchAll(/'(\w+)'/g)].map((m) => m[1]);
  const arrays = new Map(); // declared text[] variable -> table names
  for (const m of sql.matchAll(/\b(\w+)\s+text\s*\[\]\s*(?::=|=|default)\s*array\s*\[([^\]]*)\]/gi)) {
    arrays.set(m[1].toLowerCase(), namesIn(m[2]));
  }
  const out = [];
  const loop = /\b(?:for|foreach)\s+(\w+)\s+in\s+([\s\S]*?)\bloop\b([\s\S]*?)\bend\s+loop\b/gi;
  for (const m of sql.matchAll(loop)) {
    const [, loopVar, header, body] = m;
    const tables = [];
    for (const a of header.matchAll(/array\s*\[([^\]]*)\]/gi)) tables.push(...namesIn(a[1]));
    for (const id of header.matchAll(/\b(\w+)\b/g)) tables.push(...(arrays.get(id[1].toLowerCase()) ?? []));
    if (tables.length === 0) continue;
    const fmt = /format\(\s*(?:'((?:[^']|'')*)'|\$(\w*)\$([\s\S]*?)\$\2\$)\s*,\s*(\w+)\s*\)/gi;
    for (const f of body.matchAll(fmt)) {
      if (f[4].toLowerCase() !== loopVar.toLowerCase()) continue;
      const template = f[1] !== undefined ? f[1].replace(/''/g, "'") : f[3];
      if ((template.match(/%I/g) || []).length !== 1) continue;
      for (const t of new Set(tables)) out.push(`${template.replace("%I", t)};`);
    }
  }
  return out.length ? `${sql}\n${out.join("\n")}\n` : sql;
}

// Tables are keyed by bare name in public and as "schema.table" elsewhere. Without the schema, a
// statement like `create table pii.config` was read as a table called "pii" (2026-12-25: a false
// critical "Table pii has no RLS" on two repos). Tables outside public aren't served by the API by
// default, so a missing RLS there is informational rather than critical.
const tableKey = (schema, table) => {
  const sc = (schema || "public").toLowerCase();
  return sc === "public" ? table : `${sc}.${table}`;
};
const isPublicTable = (key) => !key.includes(".");

async function main() {
  const rlsNoPolicyTables = [];
  const clientTableReads = new Map(); // table -> first client file that calls .from("table")
  const findings = [];
  const migrationsDir = path.join(repoRoot, "supabase", "migrations");
  // Migration filenames are timestamp-prefixed, so a lexical sort is chronological order —
  // required so DROP POLICY statements in a later migration can retire policies a table's
  // earlier migration created (see live-policy tracking below).
  const sqlFiles = (await walk(migrationsDir, (n) => n.endsWith(".sql"))).sort();

  // Migration-derived findings below are skipped when sqlFiles is empty (no
  // supabase/migrations dir, or a repo that doesn't use migrations for schema changes),
  // but the client-side service-role-leak scan further down must still run regardless —
  // it's unrelated to whether migrations exist. See the regression test asserting this.
  const tablesCreated = new Map(); // table -> file
  if (sqlFiles.length > 0) {
    const rlsEnabled = new Set();
    // table -> Map<policyName, {cmd, permissive, rel}> — a *live* view of policies still in
    // effect after replaying every CREATE/DROP POLICY in chronological order. Without this,
    // a policy a later migration DROPs and replaces with a stricter one still shows up as
    // permissive forever, because its CREATE POLICY text never leaves the migration history.
    const livePoliciesByTable = new Map();
    const securityDefinerFns = [];

    const policyStmt =
      /(create|drop)\s+policy\s+(?:if\s+exists\s+)?(?:"([^"]+)"|(\S+))\s+on\s+(?:["`]?(\w+)["`]?\.)?["`]?(\w+)(?![\w.])["`]?([\s\S]*?);/gi;

    for (const file of sqlFiles) {
      const sql = expandTableLoops(stripSqlComments(await readFile(file, "utf8")));
      const rel = path.relative(repoRoot, file);

      for (const m of sql.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:["`]?(\w+)["`]?\.)?["`]?(\w+)["`]?/gi)) {
        tablesCreated.set(tableKey(m[1], m[2]), rel);
      }
      for (const m of sql.matchAll(
        /alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:["`]?(\w+)["`]?\.)?["`]?(\w+)["`]?\s+enable\s+row\s+level\s+security/gi,
      )) {
        rlsEnabled.add(tableKey(m[1], m[2]));
      }
      for (const m of sql.matchAll(policyStmt)) {
        const verb = m[1].toLowerCase();
        const name = (m[2] ?? m[3] ?? "").toLowerCase();
        const table = tableKey(m[4], m[5]);
        if (!livePoliciesByTable.has(table)) livePoliciesByTable.set(table, new Map());
        const tablePolicies = livePoliciesByTable.get(table);

        if (verb === "drop") {
          if (name) tablePolicies.delete(name);
          continue;
        }

        const body = (m[6] ?? "").toLowerCase();
        const cmdMatch = body.match(/for\s+(select|insert|update|delete|all)/);
        const cmd = cmdMatch ? cmdMatch[1] : "all";
        // A policy only for service_role (which bypasses RLS anyway) opens nothing to clients.
        const rolesMatch = body.match(/\bto\s+([\w\s,"]+?)(?=\s+(?:using|with)\b|$)/);
        const roles = rolesMatch ? rolesMatch[1].split(",").map((r) => r.replace(/"/g, "").trim()) : ["public"];
        const serviceOnly = roles.length > 0 && roles.every((r) => r === "service_role");
        const permissive =
          !serviceOnly && (/using\s*\(\s*true\s*\)/.test(body) || /with\s+check\s*\(\s*true\s*\)/.test(body));
        tablePolicies.set(name || `${cmd}:${tablePolicies.size}`, { cmd, permissive, rel });
      }
      for (const m of sql.matchAll(/create\s+(?:or\s+replace\s+)?function\s+(?:public\.)?["`]?(\w+)["`]?[\s\S]{0,500}?security\s+definer/gi)) {
        securityDefinerFns.push({ name: m[1], file: rel });
      }
    }

    const policiesByTable = new Map(); // table -> Set of commands ('select'|'insert'|'update'|'delete'|'all'), from LIVE policies only
    for (const [table, tablePolicies] of livePoliciesByTable) {
      const cmds = new Set();
      for (const [, policy] of tablePolicies) {
        cmds.add(policy.cmd);
        if (policy.permissive && policy.cmd === "select") {
          // USING (true) for SELECT is how public reference data (species lists, price tables, public
          // listings) is published. Worth a look, but not a hole by itself: writes stay protected.
          findings.push({
            scanner: "supabase-check",
            fingerprint: fingerprint(["supabase-public-read-policy", table, policy.rel]),
            severity: "informational",
            title: `Public read policy on "${table}"`,
            description: `A currently-live SELECT policy on "${table}" uses USING (true): every row is readable by the roles it applies to. Expected for public reference data; confirm the table holds nothing personal.`,
            security_category: "Supabase/RLS",
            file_path: policy.rel,
            remediation: "No action if the table is public reference data. Otherwise scope the policy to the owning user/organization.",
            metadata: { table, command: policy.cmd },
          });
        } else if (policy.permissive) {
          findings.push({
            scanner: "supabase-check",
            fingerprint: fingerprint(["supabase-permissive-policy", table, policy.cmd, policy.rel]),
            severity: "high",
            title: `Overly permissive RLS policy on "${table}"`,
            description: `A currently-live policy on "${table}" uses USING (true) or WITH CHECK (true) for ${policy.cmd.toUpperCase()}, allowing any authenticated (or anonymous, depending on role grants) request through with no row-level restriction.`,
            security_category: "Supabase/RLS",
            file_path: policy.rel,
            remediation: "Confirm this table is genuinely intended to be fully public for this operation. If not, scope the policy to the owning user/organization/tenant.",
            metadata: { table, command: policy.cmd },
          });
        }
      }
      policiesByTable.set(table, cmds);
    }

    for (const [table, file] of tablesCreated) {
      if (!rlsEnabled.has(table)) {
        const exposed = isPublicTable(table);
        findings.push({
          scanner: "supabase-check",
          fingerprint: fingerprint(["supabase-no-rls", table]),
          severity: exposed ? "critical" : "informational",
          title: exposed
            ? `Table "${table}" has no RLS enabled`
            : `Table "${table}" has no RLS enabled (schema not served by the API by default)`,
          description: `No "ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY" was found across scanned migrations. If this table is reachable by the anon or authenticated Postgres role, its rows may be fully readable/writable by any client holding the anon key.`,
          security_category: "Supabase/RLS",
          file_path: file,
          remediation: "Enable RLS and add explicit policies, or confirm this table is intentionally service-role-only and never exposed to PostgREST/the browser.",
          metadata: { table },
        });
        continue;
      }
      const cmds = policiesByTable.get(table) || new Set();
      if (cmds.size === 0) {
        // RLS on with no policies is deny-all for anon/authenticated: the secure, fail-closed
        // setup for service-role-only tables. Graded after the client files are read below:
        // informational, or medium when browser code queries the table (that query is denied,
        // so it is a likely broken feature rather than an exposure).
        rlsNoPolicyTables.push({ table, file });
      } else if (!cmds.has("all")) {
        for (const cmd of ["select", "insert", "update", "delete"]) {
          if (!cmds.has(cmd)) {
            findings.push({
              scanner: "supabase-check",
              fingerprint: fingerprint(["supabase-missing-policy", table, cmd]),
              severity: "informational",
              title: `Table "${table}" has no ${cmd.toUpperCase()} policy`,
              description: `RLS is enabled and other commands have policies, but no ${cmd.toUpperCase()} policy was found — that operation is denied by default for non-service-role clients. This may be intentional.`,
              security_category: "Supabase/RLS",
              file_path: file,
              metadata: { table, command: cmd },
            });
          }
        }
      }
    }

    for (const fn of securityDefinerFns) {
      findings.push({
        scanner: "supabase-check",
        fingerprint: fingerprint(["supabase-security-definer", fn.name]),
        severity: "informational",
        title: `Review SECURITY DEFINER function "${fn.name}"`,
        description: "SECURITY DEFINER functions run with the privileges of their owner (often bypassing RLS). Confirm this function validates auth.uid()/tenant scoping internally rather than trusting caller-supplied IDs.",
        security_category: "Supabase/RLS",
        file_path: fn.file,
        metadata: { function: fn.name },
      });
    }
  }

  // Client-side service-role exposure check — scan non-.server.ts/.server.tsx source files.
  // Excludes test files (never shipped to the browser, and commonly reference "service_role"
  // in mock SQL/descriptions when testing that a bypass is blocked) and known framework
  // server-entry filenames that don't follow the *.server.ts convention but are never
  // bundled client-side either (e.g. TanStack Start's src/server.ts SSR bootstrap).
  //
  // Also excludes TanStack Start API route files (src/routes/api/**) whose entire route
  // export is wrapped in the framework's own `server: { handlers: {...} } }` boundary —
  // this is a provable, framework/runtime-enforced server-only split (the router-plugin
  // compiles `server.handlers` code into server-only output; it never reaches the client
  // bundle, the same guarantee *.server.ts gets from its filename), verified empirically
  // for this exact repo pattern by grepping .output/public/**/*.js and finding zero trace
  // of such a route's imports/identifiers post-build. This is intentionally narrow: it
  // only exempts files matching this specific structural shape (createFileRoute(...) whose
  // top-level config contains a `server: { handlers: {` block covering the whole export),
  // not "anything under routes/api" — a file under that path without the wrapper, or with
  // service-role-referencing code outside it, is still flagged normally.
  const FRAMEWORK_SERVER_ENTRY_PATHS = new Set(["src/server.ts", "src/server.tsx", "src/start.ts", "src/start.tsx"]);
  const isTestFile = (relPath) => /\.(test|spec)\.[jt]sx?$/.test(relPath) || /(^|\/)__tests__\//.test(relPath);
  const isTanStackServerRoute = (relPath, content) =>
    /^src\/routes\/api\//.test(relPath) &&
    /createFileRoute\(/.test(content) &&
    /server:\s*\{\s*handlers:\s*\{/.test(content);
  const readsServiceRoleKey = (content) =>
    /(?:process\.env|import\.meta\.env|Deno\.env\.get\(|getEnv\(|\benv\??\.?\[?)\s*\.?\[?\s*["'`]?\w*SERVICE_ROLE\w*/i.test(content) ||
    /\bsb_secret_[A-Za-z0-9_-]{16,}/.test(content);
  const srcDir = path.join(repoRoot, "src");
  const clientFiles = await walk(
    srcDir,
    (n) => (n.endsWith(".ts") || n.endsWith(".tsx") || n.endsWith(".js") || n.endsWith(".jsx")) && !n.includes(".server."),
  );
  for (const file of clientFiles) {
    const rel = path.relative(repoRoot, file).replace(/\\/g, "/");
    if (isTestFile(rel) || FRAMEWORK_SERVER_ENTRY_PATHS.has(rel)) continue;
    const content = await readFile(file, "utf8").catch(() => "");
    if (isTanStackServerRoute(rel, content)) continue;
    // TanStack createServerFn handlers (the fleet's *.functions.ts files) are compiled into
    // server-only output, so their queries run with server credentials, not the browser's.
    if (!/createServerFn\s*\(/.test(content))
      for (const m of content.matchAll(/\.from\(\s*["'`](\w+)["'`]\s*\)/g))
        if (!clientTableReads.has(m[1])) clientTableReads.set(m[1], rel);
    // Flag code that reads a service-role key (from any env API) or contains a secret key itself. A bare
    // mention isn't enough: the env var's name as a label in a settings screen, or 'service_role' as a
    // role name inside a SQL/log query string, exposes nothing (2026-12-25: four false criticals in MC).
    if (readsServiceRoleKey(content)) {
      findings.push({
        scanner: "supabase-check",
        fingerprint: fingerprint(["supabase-service-role-in-client", path.relative(repoRoot, file)]),
        severity: "critical",
        title: "Possible service-role key reference in client-side code",
        description: `"${path.relative(repoRoot, file)}" is not a *.server.ts file but references "service_role" or SUPABASE_SERVICE_ROLE_KEY. If this file ships to the browser, the service-role key (which bypasses RLS entirely) could be exposed.`,
        security_category: "Secrets",
        cwe: "CWE-798",
        file_path: path.relative(repoRoot, file),
        remediation: "Move service-role usage into a *.server.ts file / server-only module that never bundles into client JS.",
        metadata: {},
      });
    }
  }

  for (const { table, file } of rlsNoPolicyTables) {
    const clientFile = clientTableReads.get(table);
    findings.push({
      scanner: "supabase-check",
      fingerprint: fingerprint(["supabase-rls-no-policies", table]),
      severity: clientFile ? "medium" : "informational",
      title: clientFile
        ? `Table "${table}" has RLS enabled but no policies, and browser code reads it`
        : `Table "${table}" has RLS enabled but no policies found`,
      description: clientFile
        ? `RLS is enabled on "${table}" with no CREATE POLICY in scanned migrations, so anon/authenticated requests are denied (fail-closed). "${clientFile}" queries it from code that can run in the browser, so that query will return nothing or fail: a likely broken feature, not an exposure.`
        : `RLS is enabled on "${table}" but no CREATE POLICY statement was found in scanned migrations. Unless policies were added outside migrations, all anon/authenticated access is denied (fail-closed): the expected setup for a service-role-only table.`,
      security_category: "Supabase/RLS",
      file_path: clientFile ?? file,
      remediation: clientFile
        ? "Add a policy scoped to the owning user/organization for the operations the browser needs, or move the query into server code (*.server.ts / a server route)."
        : "No action needed if the table is meant to be service-role only.",
      metadata: { table, ...(clientFile ? { client_file: clientFile } : {}) },
    });
  }

  await writeOut(findings);

  async function writeOut(list) {
    const fs = await import("node:fs/promises");
    await fs.mkdir(path.dirname(outFile), { recursive: true });
    await fs.writeFile(outFile, JSON.stringify({ findings: list }, null, 2));
    console.log(`Supabase static check: ${list.length} findings -> ${outFile}`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
