import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import worker from '../src/worker.js';

// ALLOW_UNAUTH_ADMIN trusts an Access policy on the owner's domain. workers.dev isn't behind it.
const accessEnv = { ...env, ALLOW_UNAUTH_ADMIN: 'true' };
const ctx = { waitUntil() {}, passThroughOnException() {} };
const get = (url) => worker.fetch(new Request(url, { headers: { Accept: 'application/json' } }), accessEnv, ctx);

describe('ALLOW_UNAUTH_ADMIN', () => {
	it('skips the secret on your own domain', async () => {
		expect((await get('https://wicketgate.example.com/admin/origins')).status).toBe(200);
		expect(await (await get('https://wicketgate.example.com/admin/auth-mode')).json()).toEqual({ authRequired: false });
	});

	it('still asks for the secret on workers.dev', async () => {
		expect((await get('https://wicketgate.someone.workers.dev/admin/origins')).status).toBe(401);
		expect(await (await get('https://wicketgate.someone.workers.dev/admin/auth-mode')).json()).toEqual({ authRequired: true });
	});
});

describe('missing KV binding', () => {
	const noKv = { ...env, WICKETGATE_KV: undefined };
	const call = (auth) => worker.fetch(new Request('https://wicketgate.example.com/admin/origins', {
		headers: { Accept: 'application/json', ...(auth && { Authorization: 'Bearer test-admin-secret' }) },
	}), noKv, ctx);

	it('asks for the secret before saying anything about setup', async () => {
		const res = await call(false);
		expect(res.status).toBe(401);
		expect(await res.text()).not.toContain('KV');
	});

	it('explains the missing binding once signed in', async () => {
		const res = await call(true);
		expect(res.status).toBe(500);
		expect((await res.json()).error).toContain('WICKETGATE_KV');
	});
});
