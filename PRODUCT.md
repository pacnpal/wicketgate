# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
One person who runs Cloudflare Tunnels at home (a homelab owner). They are the only admin. They make share links for family, friends and devices ("Dad's phone", "living room tablet", "CI server"), usually a handful of origins and up to a few dozen keys. They are often on a phone when someone asks for a link.

## Product Purpose
Wicketgate gives services behind Cloudflare Tunnel and Access an opaque share link at `/s/{key}/`. The Worker adds the origin's Access service token and proxies the request, so the person using the link needs no Cloudflare login. The dashboard at `/admin` manages origins (tunnel hostname plus service token) and access keys, and can discover tunnel hostnames through the Cloudflare API. Success: the owner can make, send and revoke a link in seconds, and can see at a glance what's shared and what's about to expire.

## Positioning
Self-hosted on the owner's own Cloudflare account, free tier, no third-party service. One link works in clients that can't do an Access login (media apps, RSS readers, git, smart TVs).

## Operating Context
- Deployed with Wrangler or the Deploy to Cloudflare button. State lives in one KV namespace.
- Dashboard auth is either the `ADMIN_SECRET` (Bearer) or an external Cloudflare Access gate (`ALLOW_UNAUTH_ADMIN`).
- Revoking a key can take about a minute because KV reads are cached at the edge.
- Usage is visible only in Workers Logs (`"event":"proxy"` lines), not in the dashboard.

## Capabilities and Constraints
- Origins: create, edit (hostname, label, token; slug is fixed), remove (cascades to its keys).
- Keys: create with optional expiry (at least 5 minutes ahead), list, copy link, revoke. The list API returns full keys.
- Discover: list tunnel hostnames, prefill an origin from one.
- List APIs cap at 500 entries and report `hasMore`.
- The dashboard is a Svelte 5 SPA built with Vite and served by the Worker from static assets under a strict CSP (no inline scripts or styles).
- Client routes must not collide with the admin API under `/admin/*`, so the dashboard uses hash routes.

## Brand Commitments
Name: Wicketgate. Voice: plain and direct, no marketing claims.

## Evidence on Hand
None. Don't invent usage stats, customers or testimonials.

## Product Principles
1. Making and sending a link is the main job. It's never more than one step from anywhere.
2. Say what a destructive action really does (removing an origin deletes its keys; revoking takes about a minute).
3. Secrets stay hidden. Service token values are never shown back.
4. Works on a phone as well as on a desktop.
