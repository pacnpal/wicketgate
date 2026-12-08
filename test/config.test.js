import { exports } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';

// Runs against wrangler.jsonc as shipped. vitest.config.js only adds ADMIN_SECRET and KV.
const BASE = 'https://wicketgate.test';

describe('shipped config', () => {
	it('requires admin auth', async () => {
		const res = await exports.default.fetch(`${BASE}/admin/auth-mode`);
		expect(await res.json()).toEqual({ authRequired: true });
	});

	it('refuses to list keys without credentials', async () => {
		const res = await exports.default.fetch(`${BASE}/admin/keys`, { headers: { Accept: 'application/json' } });
		expect(res.status).toBe(401);
	});
});
