# Wicketgate

A Cloudflare Worker that generates opaque, shareable links to services behind Cloudflare Tunnels. Clients get a single URL that just works — no tokens to configure, no headers to set, no knowledge of your infrastructure required.

```
https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/
```

That URL is the entire client configuration. It encodes which service to reach and how to authenticate with Cloudflare Access. The person using it doesn't know — or need to know — anything else.

---

## Table of contents

- [The problem](#the-problem)
- [How it works](#how-it-works)
- [Use cases](#use-cases)
- [Installation](#installation)
  - [Option A: Wrangler CLI](#option-a-wrangler-cli)
  - [Option B: Deploy to Cloudflare button](#option-b-deploy-to-cloudflare-button)
- [Configuration](#configuration)
- [Dashboard usage](#dashboard-usage)
- [Client examples](#client-examples)
- [API reference](#api-reference)
- [Auth modes](#auth-modes)
- [Security](#security)
- [Rate limiting](#rate-limiting)
- [Local development](#local-development)
- [Cost](#cost)
- [License](#license)

---

## The problem

You self-host services behind Cloudflare Tunnels with Access policies. Browser access works — you log in once and get a session cookie. But native apps and mobile clients don't speak Cloudflare Access:

- **Media apps** (Jellyfin, Plex, Navidrome clients) can't send service token headers
- **Game library apps** (Daijishō, Lemuroid, RomM clients) just see a 403
- **Home automation scripts** can't reach Home Assistant's API behind Access
- **Git clients** can't push to Gitea/Forgejo behind a tunnel
- **RSS readers** can't fetch from Miniflux or FreshRSS
- **Any app** that takes a "server URL" and nothing else

The standard workarounds — running `cloudflared` on every client device, bypassing Access entirely, or hoping the app adds Cloudflare support — are either impractical or insecure.

## How it works

```
┌──────────────┐        ┌───────────────────────┐        ┌──────────────────┐        ┌──────────────┐
│    Client     │──────▶ │   Wicketgate │──────▶ │ Cloudflare Access │──────▶ │ Your service │
│ (any app)     │        │   (this Worker)        │        │ (validates svc   │        │ (behind      │
│               │        │                        │        │  token headers)  │        │  tunnel)     │
│ Only knows:   │        │ 1. Looks up key in KV  │        │                  │        │              │
│ /s/{key}/     │        │ 2. Finds origin config │        │                  │        │              │
│               │        │ 3. Injects CF headers  │        │                  │        │              │
│               │◀────── │ 4. Proxies response    │◀────── │                  │◀────── │              │
└──────────────┘        └───────────────────────┘        └──────────────────┘        └──────────────┘
```

1. You configure an **origin** — a hostname behind a tunnel, plus its Cloudflare Access service token credentials
2. You generate an **access key** — a random opaque string tied to that origin
3. You give the client the URL `https://wicketgate.yourdomain.com/s/{key}/`
4. The Worker looks up the key, finds the origin, injects the service token headers, and proxies the request
5. The client gets a normal response. It has no idea Cloudflare Access exists.

The key reveals nothing. Not the service name, not the hostname, not the auth mechanism, not anything about your infrastructure.

## Use cases

### Media streaming

You run Jellyfin behind a tunnel. Your family needs access from their phones.

1. Add Jellyfin as an origin with its service token
2. Generate a key for "Mom's iPad"
3. Give her `https://wicketgate.yourdomain.com/s/xK9mQ2v.../` as the server URL in the Jellyfin app
4. She streams. You can revoke access any time.

### Game library

You run RomM and want to access your ROM library from Daijishō on your phone while traveling.

1. Add RomM as an origin
2. Generate a key for "my phone"
3. Plug the URL into Daijishō as the server
4. Browse your game library from anywhere

### Home automation

Home Assistant is behind a tunnel. You want scripts or other tools to reach its API remotely without exposing HA to the internet unprotected.

The companion app's login won't work through a share link. HA doesn't support being served under a path prefix like `/s/{key}/` ([home-assistant/core#21113](https://github.com/home-assistant/core/issues/21113)), so its login page can't load its scripts. What does work is HA's REST API and `/api/websocket` for clients that already have a long-lived access token.

1. Add Home Assistant as an origin
2. Generate a key for each script or tool
3. Each one gets its own URL. Revoke it on its own if it leaks.

### Git hosting

Gitea or Forgejo behind a tunnel. You want to `git push` from your laptop without running `cloudflared` locally.

```bash
# Instead of:
git remote set-url origin https://gitea.yourdomain.com/you/repo.git

# Use:
git remote set-url origin https://wicketgate.yourdomain.com/s/xK9mQ2v.../you/repo.git
```

Git just sees a URL. It works over HTTPS as normal.

### RSS feeds

Your self-hosted Miniflux or FreshRSS is behind a tunnel. Feed reader apps (NetNewsWire, Reeder, etc.) just need a server URL:

```
https://wicketgate.yourdomain.com/s/xK9mQ2v.../
```

### Sharing with non-technical people

The real power: you can give someone access to a service without explaining anything about Cloudflare, tunnels, tokens, or headers. "Here's the URL, paste it in the app" is the entire conversation.

---

## Installation

### Prerequisites

- A Cloudflare account with at least one tunnel configured
- Services behind those tunnels protected by Cloudflare Access policies
- A Cloudflare Access **service token** for each service (or a shared one)
- [Node.js](https://nodejs.org) 22.12 or later (only needed for the Wrangler CLI option and local development)

There are two ways to deploy Wicketgate: with the **Wrangler CLI**, or with the **Deploy to Cloudflare button**, which needs no local tools.

---

### Option A: Wrangler CLI

#### Step 1: Clone or download

```bash
git clone https://github.com/pacnpal/wicketgate.git
cd wicketgate
```

Or download and unzip the repository. The project layout is simple:

```
wicketgate/
├── .github/
│   └── workflows/
│       └── test.yml     # CI: runs npm test
├── dashboard/           # Admin dashboard, a Svelte app
│   ├── index.html
│   └── src/
├── src/
│   └── worker.js        # The Worker logic
├── test/                # Vitest tests
├── vite.config.js       # Dashboard build config
├── vitest.config.js     # Test config
├── wrangler.jsonc       # Deployment config
├── package.json
├── LICENSE
└── README.md
```

`npm run build` builds the dashboard into `dist/`. Wrangler runs it for you before `dev` and `deploy`, so you don't need to run it yourself.

#### Step 2: Install dependencies

```bash
npm install
```

This installs Wrangler and the tools that build the dashboard.

#### Step 3: KV namespace

Nothing to do. `wrangler.jsonc` declares the `WICKETGATE_KV` binding with no `id`, so the first `npm run deploy` creates the namespace and binds it. Later deploys keep using it.

To reuse a namespace you already have, add its ID to the block:

```jsonc
	"kv_namespaces": [
	  {
	    "binding": "WICKETGATE_KV",
	    "id": "abc123def456..."
	  }
	],
```

#### Step 4: Set secrets

```bash
# Required if you want built-in dashboard auth (recommended for workers.dev):
npx wrangler secret put ADMIN_SECRET
# Paste a strong random string, e.g.: openssl rand -base64 32

# Optional, for the Discover tab:
npx wrangler secret put CF_API_TOKEN
```

**Generating an ADMIN_SECRET:**

```bash
# macOS / Linux
openssl rand -base64 32

# Or use Python
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

**CF_API_TOKEN** is optional. Set it if you want the Discover tab to list your tunnel hostnames, or the Overview page to put the dashboard behind Cloudflare Access for you. To create one:
1. Go to [Cloudflare API Tokens](https://dash.cloudflare.com/profile/api-tokens)
2. Click **Create Token** -> **Create Custom Token**
3. Under **Permissions**, select: `Account` | `Cloudflare Tunnel` | `Read` for Discover. For the Access button, add `Account` | `Access: Apps and Policies` | `Edit`
4. Under **Account Resources**, select: `Include` | `Your Account Name`
5. Click **Continue to summary** and **Create Token**

Wicketgate finds your account ID from the token, so you don't need to set it. The one exception is a token that covers more than one account: then also run `npx wrangler secret put CF_ACCOUNT_ID` with the ID of the account that runs your tunnels. It's on your Cloudflare dashboard home page, in the right sidebar.

#### Step 5: Deploy

```bash
npm run deploy
```

This builds the dashboard and deploys the Worker with it.

Your Worker is now live at `wicketgate.YOUR_SUBDOMAIN.workers.dev`.

#### Step 6: Custom domain (recommended)

A custom domain lets you put the admin dashboard behind Cloudflare Access, and gives you a cleaner URL to share.

**Via the Cloudflare dashboard:**

1. Go to Workers & Pages → your worker → Settings → Domains & Routes
2. Click "Add" → Custom Domain
3. Enter your desired subdomain, e.g. `wicketgate.yourdomain.com`
4. Cloudflare creates the DNS record automatically

**Via DNS + wrangler route:**

1. Add a DNS `AAAA` record: `wicketgate` → `100::` (proxied / orange cloud)
2. Uncomment the `routes` block in `wrangler.jsonc` and set your domain:

```jsonc
	"routes": [
	  {
	    "pattern": "wicketgate.yourdomain.com/*",
	    "zone_name": "yourdomain.com"
	  }
	]
```

3. Redeploy: `npm run deploy`

---

### Option B: Deploy to Cloudflare button

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/pacnpal/wicketgate)

No local tools needed. The button copies Wicketgate into a new repository on your GitHub or GitLab account, then builds and deploys it. After that, every push to your copy deploys it again.

#### Step 1: Deploy

1. Click the button and sign in to Cloudflare.
2. Pick the Git account for your copy and give the project a name.
3. Set `ADMIN_SECRET` when asked. Use a long random string (see below).
4. Leave the build command (`npm run build`) and deploy command (`npm run deploy`) as they are.
5. Click **Create and deploy**.

**Generating an ADMIN_SECRET** (run in any terminal):

```bash
# macOS / Linux
openssl rand -base64 32

# Or use Python
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

The Worker is now live at `wicketgate.YOUR_SUBDOMAIN.workers.dev`. The deploy also created the `WICKETGATE_KV` namespace and bound it, so the dashboard works straight away.

> [!IMPORTANT]
> Add the binding in `wrangler.jsonc`, not in the Worker's settings in the dashboard. Every push deploys from your repository, and Wrangler treats `wrangler.jsonc` as the source of truth, so a binding added only in the dashboard can be dropped on the next deploy. The same goes for `vars` and `routes`. Secrets are safe: deploys leave them alone.

#### Step 2: Discover secrets (optional)

For the Discover page, add a `CF_API_TOKEN` secret. Go to **Workers & Pages** → your Worker → **Settings** → **Variables and Secrets** → **Add**, and choose **Secret** as the type. [Option A Step 4](#step-4-set-secrets) explains which permission the token needs. Wicketgate finds the account ID from the token.

#### Step 3: Custom domain (recommended)

Follow [Option A Step 6](#step-6-custom-domain-recommended). If you use the `routes` block, edit `wrangler.jsonc` in your repository and push, instead of running `npm run deploy`.

---

### Step 7: Protect the dashboard

The dashboard requires authentication. You can either use Wicketgate's built-in admin secret, or delegate auth to Cloudflare Access.

**Default mode — ADMIN_SECRET (required when `ALLOW_UNAUTH_ADMIN` is not `true`):**

Set an `ADMIN_SECRET` following the instructions in your chosen installation option above (Option A Step 4, or Option B Step 1). This is how the dashboard is protected right after a deploy. Neither the Deploy button nor Wrangler can create an Access policy, but the dashboard can (see below). This secret will be required to access `/admin` and `/admin/*` as long as `ALLOW_UNAUTH_ADMIN` is not set to `"true"`.

**Alternative mode — Cloudflare Access (external gate with `ALLOW_UNAUTH_ADMIN=true`):**

If you're using a custom domain, you can put the dashboard behind Cloudflare Access and skip the built-in `ADMIN_SECRET` check by setting `ALLOW_UNAUTH_ADMIN=true`.

**From the dashboard:** open it on your custom domain, sign in, and use **Put the dashboard behind Cloudflare Access** on the Overview page. Enter the email you sign in to Cloudflare with and click **Protect**. It creates a self-hosted Access app named "Wicketgate admin" on `yourdomain.com/admin`, with one policy that allows that email. It needs `CF_API_TOKEN` with `Access: Apps and Policies` | `Edit`. Then do step 6 below if you want to drop the admin secret. If you get the email wrong, edit the policy in Zero Trust, or sign in on the `workers.dev` address with `ADMIN_SECRET`.

**By hand:**

1. Go to Zero Trust → Access → Applications → Add an application
2. Choose **Self-hosted**
3. Configure:
   - **Application name**: Wicketgate Admin
   - **Subdomain**: `wicketgate` | **Domain**: `yourdomain.com`
   - **Path**: `admin`
4. Add a policy:
   - **Action**: Allow
   - **Include**: Emails — `your@email.com`
5. Save
6. Set `ALLOW_UNAUTH_ADMIN=true`:
   - **Wrangler CLI**: uncomment the `vars` block in `wrangler.jsonc` and redeploy
   - **Deploy button**: uncomment the `vars` block in your repository's `wrangler.jsonc` and push

Now `/admin` and `/admin/*` require your Cloudflare login, while `/s/*` stays open for clients.

The policy covers your own domain only. On the `workers.dev` address, the dashboard still asks for `ADMIN_SECRET`, even with `ALLOW_UNAUTH_ADMIN=true`, so keep that secret set. To take the dashboard off `workers.dev` entirely, set `"workers_dev": false` in `wrangler.jsonc`.

**Important**: Do NOT put an Access policy on the root domain or `/s/*` — that would block client requests. For the same reason, don't use the Worker's own **Access** tab ("Protect this Worker behind Access"). It covers every path, share links included.

### Step 8: Create a service token

If you don't already have one:

1. Go to Zero Trust → Access → Service Auth → Create Service Token
2. **Save both the Client ID and Client Secret immediately** — the secret is only shown once
3. Go to the Access Application for your service's hostname
4. Add a policy:
   - **Action**: Service Auth
   - **Include**: Service Token — select the one you just created

You need one service token per Access application. If multiple hostnames share an Access app, they can share a token.

---

## Configuration

### Environment variables / secrets

| Variable | Required | Description |
|----------|----------|-------------|
| `ADMIN_SECRET` | Yes* | Password for the admin dashboard and API. Required unless `ALLOW_UNAUTH_ADMIN=true` is set. |
| `ALLOW_UNAUTH_ADMIN` | No | Set to `"true"` to bypass built-in admin auth. **Only use when `/admin*` is protected by an external gate** (e.g., Cloudflare Access). |
| `CF_API_TOKEN` | No | Cloudflare API token with `Account` / `Cloudflare Tunnel` / `Read`, for the Discover tab. Add `Access: Apps and Policies` / `Edit` to let the dashboard set up Access. |
| `CF_ACCOUNT_ID` | No | Your Cloudflare account ID. Only needed when `CF_API_TOKEN` covers more than one account. |

\* Required unless `ALLOW_UNAUTH_ADMIN=true` is explicitly set (external-gate mode only).

### KV namespace

| Binding | Description |
|---------|-------------|
| `WICKETGATE_KV` | Stores all origins and access keys. Required. |

### KV data schema

| Key pattern | Value | Description |
|-------------|-------|-------------|
| `origin:{slug}` | `{ hostname, serviceTokenId, serviceTokenSecret, label, created }` | A configured origin/service |
| `key:{opaque_key}` | `{ name, origin, created, expires? }` | An access key mapped to an origin. With `expires`, KV deletes it at that time. |

---

## Dashboard usage

Go to `https://wicketgate.yourdomain.com/admin`. With built-in auth, sign in with your `ADMIN_SECRET`. The dashboard keeps it in memory only, so reloading the page signs you out. Share links run on the same domain, and this keeps the secret out of their reach.

On a computer the pages are in a sidebar. On a phone they're in a bar along the bottom. **New link** is at the top of every page. The sun and moon button switches between light and dark.

### Overview

The home page. Until you've added an origin and made a link, it shows the next setup step. After that it shows how many links are live, how many expire in the next 7 days, how many have expired, and how many origins you have. Below that are the links expiring soon and the ones you made most recently. A card under the counts shows whether Cloudflare Access guards the dashboard, and can set it up for you (see [Step 7](#step-7-protect-the-dashboard)).

### Links

To make a link:

1. Click **New link**.
2. Say who it's for ("Dad's phone", "bedroom Roku", "CI server").
3. Pick the service.
4. Pick when it expires: never, in 1, 7 or 30 days, or on a date. A link with a date works through the end of that day, in your browser's time zone, and is deleted after.
5. Click **Make link**, then **Copy link**, or **Share** on a phone to send it straight from your share sheet.

The link looks like: `https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/`

The Links page lists every link with who it's for, its service, when it was made and when it expires. Search by name, filter by service or by status (live, expiring soon, expired), and click a column heading to sort. On a phone the list shows as cards.

Click **Revoke** to kill a link. It can keep working for up to about a minute, because Cloudflare caches KV reads at the edge.

#### Seeing which links are in use

Every proxied request writes one line to Workers Logs, so you can find links nobody uses anymore, or one being used more than you expect. Open your Worker's Observability page in the Cloudflare dashboard and search for `"event":"proxy"`. Each line looks like:

```json
{"event":"proxy","key":"xK9mQ2vL","name":"Dad phone","origin":"jellyfin","method":"GET","status":200}
```

`key` is the first 8 characters of the key, the same prefix the dashboard shows. A media client sends a lot of requests, and Workers Logs has a daily cap on the Free plan. If you hit it, lower `head_sampling_rate` under `observability.logs` in `wrangler.jsonc`.

### Origins

An origin is a service Wicketgate can proxy to. Click **Add origin** and fill in:

1. **Hostname**: the tunnel hostname (`jellyfin.yourdomain.com`)
2. **Name**: a friendly name shown in the dashboard ("Media server", "Game library")
3. **Slug**: a short identifier (`jellyfin`, `romm`, `ha`), filled in from the hostname. Only used internally.
4. **Client ID**: the `CF-Access-Client-Id` of the service token for this hostname's Access application
5. **Client secret**: the `CF-Access-Client-Secret`

Each origin shows how many links use it. Click the count to see those links.

To change an origin's hostname, name or service token, click **Edit**. Leave both token fields blank to keep the current token. Its links keep working. The slug can't change, since links point at it. **Remove** deletes the origin and every link for it, so don't use it to rotate a token.

### Discover

This page uses the `CF_API_TOKEN` Worker secret to read your Cloudflare Tunnels, and finds your account from it. Click **Scan tunnels** to list every hostname it finds. Without those secrets the scan shows an error. For each hostname:

- If it's already an origin, it shows **Added**
- If not, click **Add as origin** to fill in the origin form. You just add the service token.

---

## Client examples

In every example below, the base URL is:

```
https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/
```

The client appends its API paths after the trailing slash. The Worker strips `/s/{key}` and forwards the rest.

### Jellyfin / Emby

In the Jellyfin app connection screen:

```
Server address: https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/
```

The app discovers the API at `/System/Info` and everything works normally.

### RomM + Daijishō

In Daijishō's server settings:

```
Server URL: https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/
```

### Home Assistant companion app

The companion app can't log in through a share link. HA doesn't support being served under a path prefix ([home-assistant/core#21113](https://github.com/home-assistant/core/issues/21113)). Its login page at `/auth/authorize` loads assets from root paths like `/frontend_latest/...`, which aren't under `/s/{key}/`, so the page never renders.

Clients that already hold a long-lived access token work fine. That covers scripts and integrations that call HA's API with `Authorization: Bearer`. REST calls and `/api/websocket` both pass through the proxy:

```bash
curl -H "Authorization: Bearer YOUR_HA_TOKEN" \
  https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/api/states
```

### Navidrome / Subsonic clients

In a Subsonic-compatible app (play:Sub, Symfonium, etc.):

```
Server: https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/
```

The `/rest/` API paths get forwarded normally.

### Git over HTTPS

```bash
git clone https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/youruser/yourrepo.git

# Or update an existing remote:
git remote set-url origin https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/youruser/yourrepo.git
```

### curl

```bash
# Simple GET
curl https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/api/endpoint

# POST with data
curl -X POST \
  -H "Content-Type: application/json" \
  -d '{"key": "value"}' \
  https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/api/endpoint
```

### wget

```bash
wget https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/files/document.pdf
```

### Python (requests)

```python
import requests

BASE = "https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j"

response = requests.get(f"{BASE}/api/items")
print(response.json())
```

### JavaScript (fetch)

```javascript
const BASE = "https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j";

const response = await fetch(`${BASE}/api/items`);
const data = await response.json();
```

### iOS Shortcuts / Scriptable

Use the URL directly in any HTTP action:

```
https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/api/endpoint
```

### Browser bookmark

Note: The proxy strips `Cookie` headers from requests and `Set-Cookie` from responses, so session-based web UIs (apps that require login) will not work through a bookmark. Wicketgate is best suited for API access or services that do not rely on cookies for session state. Apps whose pages load assets from absolute root paths (Home Assistant is one) also won't render under `/s/{key}/`.

For services that do work without cookies, you can bookmark the URL:

```
https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/
```

---

## API reference

All admin endpoints are under `/admin/`. Auth depends on your [auth mode](#auth-modes).

### Origins

#### List origins

```
GET /admin/origins
```

```bash
curl https://wicketgate.yourdomain.com/admin/origins \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET"
```

Response:

```json
{
  "origins": [
    {
      "slug": "jellyfin",
      "hostname": "jellyfin.yourdomain.com",
      "label": "Media server",
      "created": "2026-03-18T12:00:00.000Z"
    }
  ]
}
```

Note: credential fields (`serviceTokenId`, `serviceTokenSecret`) are omitted from list responses.

#### Create origin

```
POST /admin/origins
Content-Type: application/json
```

```bash
curl -X POST https://wicketgate.yourdomain.com/admin/origins \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "jellyfin",
    "hostname": "jellyfin.yourdomain.com",
    "label": "Media server",
    "serviceTokenId": "your-cf-access-client-id",
    "serviceTokenSecret": "your-cf-access-client-secret"
  }'
```

| Field | Required | Description |
|-------|----------|-------------|
| `slug` | Yes | Lowercase alphanumeric with hyphens. Internal identifier. |
| `hostname` | Yes | The tunnel hostname. |
| `serviceTokenId` | Yes | CF-Access-Client-Id for this hostname's Access application. |
| `serviceTokenSecret` | Yes | CF-Access-Client-Secret. |
| `label` | No | Friendly name for the dashboard. Defaults to the slug. |

#### Update origin (partial)

```
PATCH /admin/origins/{slug}
Content-Type: application/json
```

```bash
curl -X PATCH https://wicketgate.yourdomain.com/admin/origins/jellyfin \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"label": "Jellyfin (new name)"}'
```

Only include fields you want to change. To clear the label, pass `"label": ""`.

#### Replace origin (full)

```
PUT /admin/origins/{slug}
Content-Type: application/json
```

```bash
curl -X PUT https://wicketgate.yourdomain.com/admin/origins/jellyfin \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"hostname": "jellyfin.example.com", "serviceTokenId": "id", "serviceTokenSecret": "secret", "label": "Jellyfin"}'
```

Replaces the entire origin record. `hostname`, `serviceTokenId`, and `serviceTokenSecret` are all required. `label` is optional (defaults to the slug). The `created` timestamp is preserved.

#### Delete origin

```
DELETE /admin/origins/{slug}
```

```bash
curl -X DELETE https://wicketgate.yourdomain.com/admin/origins/jellyfin \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET"
```

Warning: existing access keys for this origin will stop working.

### Access keys

#### List keys

```
GET /admin/keys
```

```bash
curl https://wicketgate.yourdomain.com/admin/keys \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET"
```

Response:

```json
{
  "keys": [
    {
      "key": "xK9mQ2vL8nP4wR7jAb3cDe...",
      "name": "Dad's phone",
      "origin": "jellyfin",
      "created": "2026-03-18T14:30:00.000Z",
      "expires": "2030-03-25T23:59:59.000Z"
    }
  ]
}
```

#### Create key

```
POST /admin/keys
Content-Type: application/json
```

```bash
curl -X POST https://wicketgate.yourdomain.com/admin/keys \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"name": "Dad phone", "origin": "jellyfin", "expires": "2030-03-25T23:59:59Z"}'
```

| Field | Required | Description |
|-------|----------|-------------|
| `name` | No | Who/what this is for. Defaults to "unnamed". |
| `origin` | Yes | Slug of the origin this key can access. Must already exist. |
| `expires` | No | ISO 8601 date and time. The key stops working then, and KV deletes it. At least 5 minutes in the future. Leave it out for a key that never expires. |

Response:

```json
{
  "key": "xK9mQ2vL8nP4wR7jAb3cDe...",
  "name": "Dad phone",
  "origin": "jellyfin",
  "expires": "2030-03-25T23:59:59.000Z"
}
```

The share URL is: `https://wicketgate.yourdomain.com/s/{key}/`

#### Revoke key

```
DELETE /admin/keys/{key}
```

```bash
curl -X DELETE https://wicketgate.yourdomain.com/admin/keys/xK9mQ2vL8nP4wR7jAb3cDe... \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET"
```

Takes effect within about a minute. KV reads are cached at Cloudflare's edge, so a location that just served the key can keep accepting it until its cache expires.

### Tunnel discovery

```
GET /admin/discover
```

```bash
curl https://wicketgate.yourdomain.com/admin/discover \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET"
```

Requires the `CF_API_TOKEN` Worker secret, and returns 400 without it. The account comes from `CF_ACCOUNT_ID` if set, otherwise from the token. A token that covers more than one account also returns 400 until `CF_ACCOUNT_ID` is set.

### Access protection

```
GET  /admin/access
POST /admin/access   {"email": "you@example.com"}
```

`GET` reports whether an Access app covers `/admin` on the host you called. Only an app on the whole host, `{host}/*` or `{host}/admin` counts. An app on `{host}/admin/*` alone leaves bare `/admin` out. `state` is `protected` (with `app`, its name, and `coversShareLinks`, true when an app on the whole host or on `/s/` asks for sign-in there, so share links do too; `open` carries it as well), `unverified` (with `app`: an app on `/admin` or a path under it has a Bypass policy, a rule that includes Everyone, or a public path override that could match `/admin`), `open`, `workers-dev`, `no-token`, `no-permission` or `error` (with `message`). `POST` creates a self-hosted Access app on `{host}/admin` that allows the given email, and returns 201 with `state: "protected"` and the same `coversShareLinks`. It does nothing if `/admin` is already `protected`, and returns 409 for every other state but `open`. For `unverified`, fix that app's policies in Zero Trust instead. The token needs `Access: Apps and Policies` | `Edit`.

Response:

```json
{
  "hostnames": [
    {
      "hostname": "jellyfin.yourdomain.com",
      "tunnelName": "homelab",
      "suggestedSlug": "jellyfin",
      "configured": false
    },
    {
      "hostname": "ha.yourdomain.com",
      "tunnelName": "homelab",
      "suggestedSlug": "ha",
      "configured": true
    }
  ]
}
```

### Auth mode check

```
GET /admin/auth-mode
```

Returns whether built-in auth is enabled. Used by the dashboard to decide whether to show the login screen. No auth required for this endpoint.

```json
{ "authRequired": true }
```

---

## Auth modes

The dashboard and admin API support two modes:

### Mode 1: Built-in auth (ADMIN_SECRET) — default

`ADMIN_SECRET` **must be set** by default. The dashboard shows a login screen and all API requests must authenticate.

The API accepts two auth methods:

**Bearer token** (used by the dashboard):
```
Authorization: Bearer YOUR_ADMIN_SECRET
```

**HTTP Basic Auth** (for curl, browsers, etc.):
```bash
# Username is ignored, password is the ADMIN_SECRET
curl -u :YOUR_ADMIN_SECRET https://wicketgate.yourdomain.com/admin/keys
```

If a browser hits an API endpoint without credentials, it gets a `401` with `WWW-Authenticate: Basic` header, triggering the browser's native login prompt.

### Mode 2: External gate only (ALLOW_UNAUTH_ADMIN)

If you protect `/admin*` with an external gate (e.g., Cloudflare Access), you can skip the built-in secret by setting `ALLOW_UNAUTH_ADMIN=true`. In this mode, no `ADMIN_SECRET` is needed and the dashboard loads without a login screen.

```jsonc
	// wrangler.jsonc, only when /admin* is behind Cloudflare Access
	"vars": {
	  "ALLOW_UNAUTH_ADMIN": "true"
	},
```

> ⚠️ **Warning:** Setting `ALLOW_UNAUTH_ADMIN=true` without an external auth gate makes the admin API fully public. Anyone can create or revoke keys and origins.

**You can use both.** If you put `/admin*` behind Cloudflare Access AND set `ADMIN_SECRET`, a user must pass both gates. This is the most secure option.

---

## Security

### What the client sees

A client using `https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/api/items` knows:

- There's a domain called `wicketgate.yourdomain.com`
- There's a path starting with `/s/` and a random string
- The service returns data

A client does **not** see:

- The real hostname of the service
- That Cloudflare Access is involved
- Any service token credentials
- What other services the broker can reach
- Any other users' keys

### Error messages

Error responses are deliberately vague:

| Situation | Response |
|-----------|----------|
| Invalid key | `403 Access denied.` |
| Origin not configured or fetch error | `502 Service unavailable.` |
| Path traversal attempt | `400 Not found.` |
| Unknown URL pattern | `404 Not found.` |

No internal details, hostnames, or configuration info is ever leaked.

### Where credentials live

| Credential | Stored in | Exposed to |
|------------|-----------|------------|
| CF Access service token ID/secret | KV (per origin) | Never leaves Cloudflare's edge |
| Admin secret | Worker secret | Never sent to clients |
| Client access keys | KV | Only in the share URL |

### Timing-safe comparison

All secret/key validation uses constant-time comparison to prevent timing attacks.

### CORS

The Worker returns `Access-Control-Allow-Origin: *` on proxy responses, so browser-based clients can use a share link. Preflights under `/s/` echo back any valid header names the client asks for, so custom headers like `X-Emby-Authorization` or `X-Api-Key` work, and proxied responses expose every header the Worker doesn't strip, except `Set-Cookie`. If you know your client origins, restrict this in the `proxyCorsHeaders()` function in `worker.js`.

### Key entropy

Access keys are 32 random bytes (256 bits of entropy), URL-safe base64 encoded. Brute-forcing a key at 1 billion attempts per second would take approximately 3.7×10^60 years.

---

## Rate limiting

Cloudflare rate limiting rules can slow down anyone hammering `/s/` with guessed keys. What you can set depends on your plan ([Cloudflare's plan table](https://developers.cloudflare.com/waf/rate-limiting-rules/#availability)):

- **Free**: 1 rule. Match on path, count per IP, 10 second period, 10 second block.
- **Pro**: 2 rules. Periods up to 1 minute, blocks up to 1 hour. Still counts every request.
- **Business and up**: a counting expression, so you can count only `403` responses. Periods up to 10 minutes, blocks up to 1 day.

Create the rule under your domain → Security → WAF → Rate limiting rules.

**Free plan.** The rule counts every request on `/s/`, good or bad, so the rate has to sit well above what a media client sends while streaming or loading a library full of thumbnails:

- **If**: URI Path starts with `/s/`
- **Rate**: 300 requests per 10 seconds per IP
- **Then**: Block for 10 seconds

Raise the rate if a real client trips it.

**Business or higher.** Count only failed keys, so normal traffic never adds to the count:

- **If**: URI Path starts with `/s/`
- **Counting expression**: response code equals `403`
- **Rate**: 10 requests per 1 minute per IP
- **Then**: Block for 10 minutes

---

## Local development

```bash
# Local dev server with local KV (starts empty)
npm run dev

# Local dev server using your production KV data
npx wrangler dev --remote
```

The dashboard is at `http://localhost:8787/admin`. Wrangler builds it on start and rebuilds when a file in `dashboard/` changes. Reload the page to see the change.

For hot reload while you work on the dashboard, run `npm run dev:ui` alongside `npm run dev` and open `http://localhost:5173/admin/`. Vite serves the dashboard and sends API calls and share links to `wrangler dev`.

Put local secrets in `.dev.vars`. Copy `.dev.vars.example` to start:

```bash
cp .dev.vars.example .dev.vars
```

To seed local KV with test data:

```bash
# Create a test origin
curl -X POST http://localhost:8787/admin/origins \
  -H "Authorization: Bearer your-local-admin-secret" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "test",
    "hostname": "httpbin.org",
    "serviceTokenId": "fake-id",
    "serviceTokenSecret": "fake-secret",
    "label": "Test service"
  }'

# Create a test key
curl -X POST http://localhost:8787/admin/keys \
  -H "Authorization: Bearer your-local-admin-secret" \
  -H "Content-Type: application/json" \
  -d '{"name": "test-key", "origin": "test"}'
```

### Running tests

```bash
npm install
npm test
npm run check
```

Tests run the Worker in the local Workers runtime with Vitest. They get their own empty KV namespace and admin secret from `vitest.config.js`, so you don't need a Cloudflare account. `npm test` builds the dashboard first. `npm run check` type-checks the dashboard's Svelte files. CI runs `npm test` on every push and pull request.

---

## Cost

| Resource | Free tier | Your likely usage |
|----------|-----------|-------------------|
| Worker requests | 100,000/day | A few hundred at most |
| KV reads | 100,000/day | A few hundred at most |
| KV writes | 1,000/day | A few per week |
| KV storage | 1 GB | A few KB |
| Custom domain | Free | — |
| Cloudflare Access | Free (up to 50 users) | 1 user (you) |

For personal/family use, everything is well within free tier limits.

---

## License

This is free and unencumbered software released into the public domain under [The Unlicense](LICENSE).

You can do anything you want with it. No attribution required. No restrictions. Copy it, modify it, sell it, embed it in your own project — whatever you want.