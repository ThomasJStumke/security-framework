# Progress log

Newest entry at the top.

## 2027-01-01: robots.txt and web manifests count as static files

- Changed: for ZAP's rule 10098, `.txt` and `.webmanifest` are static files like images and scripts.
- Why: 17 apps showed a medium finding for `robots.txt` or the app manifest. Listed first, those files could also hide a page or API route with the same header.

## 2026-12-27: Bun comes straight from GitHub

- Changed: the performance and homelab deploy workflows download Bun from its GitHub release, with a 5-minute limit on that step.
- Why: `setup-bun` at our pinned version goes through bun.sh, which answered 502 on 2026-12-27. Every daily performance job failed after about 15 minutes, each holding the shared build slot, and homelab releases would have failed the same way.
- Changed: the performance job may take 180 minutes (was 30), because waiting for the shared build slot (up to 150 minutes) counts against it.
- Note: the 2026-12-26 cancellations had another cause (a leftover `adb` process held the build slot), fixed that morning in unity-bridge-core.

## 2026-12-26: accepted "Cross-Domain Misconfiguration" findings stay accepted

- Changed: ZAP's rule 10098 (Access-Control-Allow-Origin: *) gets one identity per site when every address it lists is a static file. A page or API route in the list is reported instead, with its own identity.
- Why: Vercel sends the header on static files, and build file names change, so each release made a "new" finding (9 apps open on 2026-12-26 after being accepted before).
- Open: identities change once, so each app shows it one last time after its next scan. Accept it there and it stays.

## 2026-12-26: challenged Nuclei scans are reported as incomplete

- Changed: after Nuclei, one request checks whether Vercel is challenging the scanner. If so, the scan is submitted as failed with one "scan incomplete" finding instead of passing.
- Why: on 2026-12-25 Vercel challenged the homelab about 20 seconds into the Fin Tracker scan, and the same pattern showed on 13 other sites, yet the runs were green.
- Open: until the homelab address is allowed through Vercel's protection on each scanned project, expect one high "scan incomplete" finding per app. ZAP is not covered by this check.

## 2026-12-25 — supabase-check accuracy

**What changed**
- d359be5: non-public schema tables keyed schema.table (informational without RLS); service_role-only policies not counted as permissive; SELECT USING (true) is informational "Public read policy" (writes with true stay high); service-role key flagged only for real env reads or sb_secret_ literals. 15/15 tests.

## 2026-12-05: Security page clean-up

- Changed: reusable-vercel-prebuilt waits out a promotion already in progress (035fa26); supabase-check grades RLS-with-no-policies as informational, or medium when browser code reads the table (fba1564); the normalizer drops Semgrep findings under .claude/ (3a2065a).
- Why: Mission Control's Security page showed 17 critical and 152 high findings across the fleet. Most were outdated dependency versions, stale lockfiles or checker noise rather than real exposures.
- Decisions: same-major overrides only (no blanket updates; TypeScript stays at 6.0.3, TanStack pins untouched). Fixes that need a new major version under build-time tools (tar 8, zod 4) are accepted risk where the tool does not support them yet.
- Open: the Security page updates once these commits reach main (production release) and the next scan runs.
