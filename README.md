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
  - [Option B: Cloudflare Dashboard (Web UI)](#option-b-cloudflare-dashboard-web-ui)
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
- [Node.js](https://nodejs.org) 22.12 or later (only needed for the Wrangler CLI option)

There are two ways to deploy Wicketgate: using the **Wrangler CLI** (recommended for repeatability) or entirely through the **Cloudflare Dashboard** (no local tooling required).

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
├── src/
│   ├── worker.js        # The Worker logic
│   └── dashboard.html   # Admin dashboard UI
├── test/                # Vitest tests
├── vitest.config.js     # Test config
├── wrangler.jsonc       # Deployment config
├── package.json
├── LICENSE
└── README.md
```

#### Step 2: Install Wrangler

```bash
npm install
```

Or if you have Wrangler installed globally, skip this.

#### Step 3: Create a KV namespace

```bash
npx wrangler kv namespace create WICKETGATE_KV
```

You'll see output like:

```
🌀 Creating namespace with title "wicketgate-WICKETGATE_KV"
✨ Success!
Add the following to your configuration file in your kv_namespaces array:
[[kv_namespaces]]
binding = "WICKETGATE_KV"
id = "abc123def456..."
```

open `wrangler.jsonc` and uncomment/update the KV section:

```jsonc
	"kv_namespaces": [
	  {
	    "binding": "WICKETGATE_KV",
	    "id": "abc123def456..."    // ← paste your actual ID here
	  }
	],
```

> [!TIP]
> If `wrangler login` or the creation command gets stuck in your terminal, you can easily create the namespace directly from the Cloudflare Dashboard! In the left sidebar, go to **Workers & Pages** → **KV**, click **Create a namespace**, name it `WICKETGATE_KV`, and grab the ID from there to paste into your config.

#### Step 4: Set secrets

```bash
# Required if you want built-in dashboard auth (recommended for workers.dev):
npx wrangler secret put ADMIN_SECRET
# Paste a strong random string, e.g.: openssl rand -base64 32

# Optional, for the Discover tab:
npx wrangler secret put CF_API_TOKEN
npx wrangler secret put CF_ACCOUNT_ID
```

**Generating an ADMIN_SECRET:**

```bash
# macOS / Linux
openssl rand -base64 32

# Or use Python
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

**CF_API_TOKEN** is optional. Set it if you want the Discover tab to list your tunnel hostnames. To create one:
1. Go to [Cloudflare API Tokens](https://dash.cloudflare.com/profile/api-tokens)
2. Click **Create Token** -> **Create Custom Token**
3. Under **Permissions**, select: `Account` | `Cloudflare Tunnel` | `Read`
4. Under **Account Resources**, select: `Include` | `Your Account Name`
5. Click **Continue to summary** and **Create Token**

**CF_ACCOUNT_ID** is on your Cloudflare dashboard home page, right sidebar.

#### Step 5: Deploy

```bash
npm run deploy
```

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

### Option B: Cloudflare Dashboard (Web UI)

No local tooling required — everything is done in your browser.

#### Step 1: Get the worker code

Download both `src/worker.js` and `src/dashboard.html` from the [Wicketgate repository](https://github.com/pacnpal/wicketgate). Both files are required — `worker.js` imports `dashboard.html` to serve the admin UI.

#### Step 2: Create the Worker

1. Log in to [dash.cloudflare.com](https://dash.cloudflare.com)
2. Go to **Workers & Pages** in the left sidebar
3. Click **Create** → **Create Worker**
4. Change the name from the auto-generated value to `wicketgate`
5. Click **Deploy** — this creates a placeholder Worker
6. On the success screen click **Edit code**
7. In the code editor, select all existing code and delete it
8. Paste the entire contents of `src/worker.js`
9. In the file list on the left of the editor, click **+** (Add file), name it `dashboard.html`, and paste the entire contents of `src/dashboard.html`
10. Click **Deploy** in the top-right to save and publish

Your Worker is now live at `wicketgate.YOUR_SUBDOMAIN.workers.dev`.

#### Step 3: Create a KV namespace

1. In the left sidebar of the Cloudflare dashboard, go to **Workers & Pages** → **KV**
2. Click **Create a namespace**
3. Enter `WICKETGATE_KV` as the name and click **Add**

#### Step 4: Bind the KV namespace to your Worker

1. Go to **Workers & Pages** → **wicketgate** → **Settings**
2. Scroll to **Bindings** and click **Add**
3. Choose **KV namespace**
4. Set **Variable name** to `WICKETGATE_KV`
5. Select the `WICKETGATE_KV` namespace you just created from the dropdown
6. Click **Deploy** to apply the binding

#### Step 5: Set secrets

1. Go to **Workers & Pages** → **wicketgate** → **Settings**
2. Scroll to **Variables and Secrets** and click **Add**
3. Choose **Secret** as the type
4. Add each secret:

| Variable name | Value | Required? |
|---------------|-------|-----------|
| `ADMIN_SECRET` | A strong random string (see below) | Yes* |
| `CF_API_TOKEN` | Cloudflare API token with `Account` / `Cloudflare Tunnel` / `Read` (see [Option A Step 4](#step-4-set-secrets)) | No, only for the Discover tab |
| `CF_ACCOUNT_ID` | Your Cloudflare account ID (dashboard home page, right sidebar) | No, only for the Discover tab |

5. Click **Deploy** after adding all secrets

**Generating an ADMIN_SECRET** (run locally or in any terminal):

```bash
# macOS / Linux
openssl rand -base64 32

# Or use Python
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

\* Required unless `ALLOW_UNAUTH_ADMIN=true` is set (external-gate mode — see [Step 7](#step-7-protect-the-dashboard)).

#### Step 6: Custom domain (recommended)

A custom domain lets you put the admin dashboard behind Cloudflare Access, and gives you a cleaner URL to share.

1. Go to **Workers & Pages** → **wicketgate** → **Settings** → **Domains & Routes**
2. Click **Add** → **Custom Domain**
3. Enter your desired subdomain, e.g. `wicketgate.yourdomain.com`
4. Cloudflare creates the DNS record automatically

---

### Step 7: Protect the dashboard

The dashboard requires authentication. You can either use Wicketgate's built-in admin secret, or delegate auth to Cloudflare Access.

**Default mode — ADMIN_SECRET (required when `ALLOW_UNAUTH_ADMIN` is not `true`):**

Set an `ADMIN_SECRET` following the instructions in your chosen installation option above (CLI Step 4 or Web UI Step 5). This secret will be required to access `/admin` and `/admin/*` as long as `ALLOW_UNAUTH_ADMIN` is not set to `"true"`.

**Alternative mode — Cloudflare Access (external gate with `ALLOW_UNAUTH_ADMIN=true`):**

If you're using a custom domain, you can put the dashboard behind Cloudflare Access and skip the built-in `ADMIN_SECRET` check by setting `ALLOW_UNAUTH_ADMIN=true`:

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
   - **Web UI**: go to Workers & Pages → wicketgate → Settings → Variables and Secrets → Add → choose **Text** type → name `ALLOW_UNAUTH_ADMIN`, value `true` → click Deploy

Now `/admin` and `/admin/*` require your Cloudflare login, while `/s/*` stays open for clients.

**Important**: Do NOT put an Access policy on the root domain or `/s/*` — that would block client requests.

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
| `CF_API_TOKEN` | No | Cloudflare API token with `Account` / `Cloudflare Tunnel` / `Read`. Needed for the Discover tab. |
| `CF_ACCOUNT_ID` | No | Your Cloudflare account ID. Needed for the Discover tab. |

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

Go to `https://wicketgate.yourdomain.com/admin`.

The dashboard has three tabs:

### Access Keys tab

This is the primary view. To create a new access link:

1. Enter a name — who or what this is for ("Dad's phone", "bedroom Roku", "CI server")
2. Select the service from the dropdown
3. Optionally pick an expiry date. The link works through the end of that day, in your browser's time zone, and is deleted after. Leave it blank for a link that never expires.
4. Click **Generate link**
5. Copy the link and send it to the person

The link looks like: `https://wicketgate.yourdomain.com/s/xK9mQ2vL8nP4wR7j/`

Active keys are listed below with their name, creation date, expiry date if set, associated service, and a copy button. Click **Revoke** to kill a key. It can keep working for up to about a minute, because Cloudflare caches KV reads at the edge.

#### Seeing which links are in use

Every proxied request writes one line to Workers Logs, so you can find links nobody uses anymore, or one being used more than you expect. Open your Worker's Observability page in the Cloudflare dashboard and search for `"event":"proxy"`. Each line looks like:

```json
{"event":"proxy","key":"xK9mQ2vL","name":"Dad phone","origin":"jellyfin","method":"GET","status":200}
```

`key` is the first 8 characters of the key, the same prefix the dashboard shows. A media client sends a lot of requests, and Workers Logs has a daily cap on the Free plan. If you hit it, lower `head_sampling_rate` under `observability.logs` in `wrangler.jsonc`.

### Origins tab

Configure services wicketgate can proxy to:

1. **Slug** — a short identifier (`jellyfin`, `romm`, `ha`). Only used internally.
2. **Label** — a friendly name shown in the dashboard ("Media server", "Game library")
3. **Hostname** — the tunnel hostname (`jellyfin.yourdomain.com`)
4. **Service token ID** — the `CF-Access-Client-Id` for this hostname's Access application
5. **Service token secret** — the `CF-Access-Client-Secret`

To change an origin's hostname, label or service token, click **Edit**. Leave both token fields blank to keep the current token. Its access keys keep working. The slug can't change, since keys point at it. **Remove** deletes the origin and every access key for it, so don't use it to rotate a token.

### Discover tab

This tab uses the `CF_API_TOKEN` and `CF_ACCOUNT_ID` Worker secrets to query your Cloudflare Tunnels and lists every hostname it finds. Set them with `npx wrangler secret put` or in the dashboard under **Variables and Secrets**. Without them the tab returns an error. For each hostname:

- If it's already configured as an origin, it shows a "configured" badge
- If not, click **Add as origin** to prefill the origin form — you just need to add the service token credentials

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
      "expires": "2026-03-25T23:59:59.000Z"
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
  -d '{"name": "Dad phone", "origin": "jellyfin", "expires": "2026-03-25T23:59:59Z"}'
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
  "expires": "2026-03-25T23:59:59.000Z"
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

Requires the `CF_API_TOKEN` and `CF_ACCOUNT_ID` Worker secrets. Returns 400 if either is missing.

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
npx wrangler dev

# Local dev server using your production KV data
npx wrangler dev --remote
```

The dashboard is at `http://localhost:8787/admin`.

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
```

Tests run the Worker in the local Workers runtime with Vitest. They get their own empty KV namespace and admin secret from `vitest.config.js`, so you don't need a Cloudflare account. CI runs the same command on every push and pull request.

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