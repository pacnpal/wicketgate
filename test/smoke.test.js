import { exports } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';

const BASE = 'https://wicketgate.test';
const auth = { Authorization: 'Bearer test-admin-secret' };

function randomKey() {
	const bytes = crypto.getRandomValues(new Uint8Array(32));
	return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

describe('smoke', () => {
	it('redirects / to /admin', async () => {
		const res = await exports.default.fetch(`${BASE}/`, { redirect: 'manual' });
		expect(res.status).toBe(302);
		expect(res.headers.get('Location')).toBe(`${BASE}/admin`);
	});

	it('serves the dashboard under a strict CSP with no inline code', async () => {
		const res = await exports.default.fetch(`${BASE}/admin`);
		expect(res.status).toBe(200);
		expect(res.headers.get('Content-Type')).toContain('text/html');
		expect(res.headers.get('X-Frame-Options')).toBe('DENY');
		const csp = res.headers.get('Content-Security-Policy');
		expect(csp).toContain("script-src 'self';");
		expect(csp).toContain("style-src 'self';");
		expect(csp).not.toContain('unsafe-inline');
		const html = await res.text();
		// Every script and stylesheet is a file the CSP allows. An inline one would be blocked.
		expect(html).not.toMatch(/<style|<script(?![^>]*\ssrc=)|\sstyle=/i);
		const script = html.match(/<script[^>]*\ssrc="([^"]+)"/)[1];
		expect(script).toMatch(/^\/admin\/assets\//);

		const js = await exports.default.fetch(`${BASE}${script}`);
		expect(js.status).toBe(200);
		expect(js.headers.get('Cache-Control')).toContain('immutable');
		expect(js.headers.get('X-Content-Type-Options')).toBe('nosniff');
	});

	it('serves the dashboard at /admin/ too, and 404s a missing asset', async () => {
		expect((await exports.default.fetch(`${BASE}/admin/`)).status).toBe(200);
		expect((await exports.default.fetch(`${BASE}/admin/assets/missing.js`)).status).toBe(404);
	});

	it('reports auth mode as JSON', async () => {
		const res = await exports.default.fetch(`${BASE}/admin/auth-mode`);
		expect(res.status).toBe(200);
		expect(await res.json()).toEqual({ authRequired: true });
	});

	it('denies an unknown proxy key', async () => {
		const key = randomKey();
		expect(key).toHaveLength(43);
		const res = await exports.default.fetch(`${BASE}/s/${key}/`);
		expect(res.status).toBe(403);
	});

	it('rejects admin API calls without auth', async () => {
		const res = await exports.default.fetch(`${BASE}/admin/origins`, { headers: { Accept: 'application/json' } });
		expect(res.status).toBe(401);
	});

	it('creates and lists an origin and a key with the admin secret', async () => {
		let res = await exports.default.fetch(`${BASE}/admin/origins`, { headers: auth });
		expect(res.status).toBe(200);

		res = await exports.default.fetch(`${BASE}/admin/origins`, {
			method: 'POST',
			headers: { ...auth, 'Content-Type': 'application/json' },
			body: JSON.stringify({
				slug: 'smoke',
				hostname: 'smoke.example.com',
				serviceTokenId: 'id',
				serviceTokenSecret: 'secret',
			}),
		});
		expect(res.status).toBe(201);

		res = await exports.default.fetch(`${BASE}/admin/keys`, {
			method: 'POST',
			headers: { ...auth, 'Content-Type': 'application/json' },
			body: JSON.stringify({ name: 'smoke-key', origin: 'smoke' }),
		});
		expect(res.status).toBe(201);
		const { key } = await res.json();
		expect(key).toHaveLength(43);

		res = await exports.default.fetch(`${BASE}/admin/origins`, { headers: auth });
		const { origins } = await res.json();
		expect(origins).toContainEqual(expect.objectContaining({ slug: 'smoke', hostname: 'smoke.example.com' }));
		for (const origin of origins) {
			expect(origin).not.toHaveProperty('serviceTokenSecret');
			expect(origin).not.toHaveProperty('serviceTokenId');
		}

		res = await exports.default.fetch(`${BASE}/admin/keys`, { headers: auth });
		const { keys } = await res.json();
		expect(keys).toContainEqual(expect.objectContaining({ key, name: 'smoke-key', origin: 'smoke' }));
	});
});
