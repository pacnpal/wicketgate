# Project: Wicketgate

## What This Is
A Cloudflare Worker that gives services behind Cloudflare Tunnel + Access an opaque share link at `/s/{key}/...`. The Worker looks the key up in KV, adds that origin's Access service token headers, and proxies the request. An admin dashboard at `/admin` manages origins and keys, and can discover tunnel hostnames through the Cloudflare API.

## Tech Stack
- Plain JavaScript ES modules on Cloudflare Workers, no runtime dependencies
- Admin dashboard: Svelte 5 built by Vite into `dist/admin`, served from the `ASSETS` binding
- KV namespace `WICKETGATE_KV` holds all state
- Wrangler 4 for dev and deploy. Node >=22.12, CI runs Node 26
- Vitest 5 with `@cloudflare/vitest-plugin`, so tests run inside workerd

## Code Conventions
- The Worker is one file, `src/worker.js`. Add code there under the existing section comments. The dashboard is the Svelte app in `dashboard/`. The Worker serves it itself (`run_worker_first`), so it gets `DASHBOARD_CSP` and the security headers. That CSP has no `unsafe-inline`, so no inline `style=` or `<script>` in the dashboard.
- KV keys: `origin:{slug}` holds `{ hostname, serviceTokenId, serviceTokenSecret, label }`, `key:{key}` holds `{ name, origin, created, expires? }`.
- Build responses with `secureJsonResponse`, `secureJsonError` or `adminJsonResponse` so every response carries the security headers.
- Put limits and timeouts in the named constants at the top of `worker.js`.
- Compare secrets with `timingSafeEqual`. Read request bodies with `safeLimitedJson`.
- Indent with tabs, use single quotes.
- Tests call the Worker through `exports.default.fetch` from `cloudflare:workers`. Admin requests send `Authorization: Bearer test-admin-secret`, set in `vitest.config.js`.

## Boundaries
- `wrangler.jsonc` ships a live `kv_namespaces` block with no `id`, so the Deploy to Cloudflare button and `wrangler deploy` create the namespace. Never add an `id` there. Leave the `routes` and `vars` blocks commented out; each user fills them in. Tests bind their own KV.
- Keep `"workers_dev": true` and `"preview_urls": false` set explicitly. On `*.workers.dev`, `/admin` always requires `ADMIN_SECRET`, even with `ALLOW_UNAUTH_ADMIN=true`, because an Access policy on the user's domain doesn't cover it.
- `ADMIN_SECRET`, `CF_API_TOKEN` and `CF_ACCOUNT_ID` live in Worker secrets only.
- In `handleProxy`, apply CORS last with `proxyCorsHeaders`, after the header scrub, so Expose-Headers matches what's left.
- A 101 response must pass `webSocket`. Workers rejects it otherwise.
- Run `npm test` before finishing. It builds the dashboard first. For dashboard changes, also run `npm run check`. For config or deploy changes, also run `npx wrangler deploy --dry-run --outdir /tmp/wg-dry`.

## Quick Reference
- Entry: `src/worker.js`. `fetch` routes `/s/*` to `handleProxy`, `/admin/*` to `handleAdmin`.
- Dashboard: `dashboard/src/App.svelte`, pages in `dashboard/src/pages/`, shared state and API calls in `dashboard/src/lib/store.svelte.js`.
- Tests: `test/*.test.js`
- Setup, secrets, Access policy and use cases: `README.md`
- Home Assistant can't run under a path prefix. See the Home automation section of the README.
- CI: `.github/workflows/test.yml` runs `npm test`. Renovate opens the dependency PRs.

## Agent skills

### Issue tracker

Issues live in GitHub Issues for pacnpal/wicketgate, handled with the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `CONTEXT.md` and `docs/adr/` at the repo root, created when first needed. See `docs/agents/domain.md`.
