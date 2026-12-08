import { env } from 'cloudflare:workers';
import { afterEach, describe, expect, it, vi } from 'vitest';
import worker from '../src/worker.js';

const auth = { Authorization: 'Bearer test-admin-secret', 'Content-Type': 'application/json' };
const withToken = { ...env, CF_API_TOKEN: 'test-token', CF_ACCOUNT_ID: 'acct' };
const ctx = { waitUntil() {}, passThroughOnException() {} };
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const call = (testEnv, { host = 'links.example.com', method = 'GET', body } = {}) =>
	worker.fetch(new Request(`https://${host}/admin/access`, { method, headers: auth, body: body && JSON.stringify(body) }), testEnv, ctx);

afterEach(() => vi.restoreAllMocks());

describe('GET /admin/access', () => {
	it('says workers.dev can’t be protected', async () => {
		expect((await (await call(withToken, { host: 'wg.someone.workers.dev' })).json()).state).toBe('workers-dev');
	});

	it('asks for a token when there is none', async () => {
		expect((await (await call({ ...env, CF_API_TOKEN: undefined })).json()).state).toBe('no-token');
	});

	it('finds an app that covers /admin', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [
			{ name: 'Other', domain: 'other.example.com' },
			{ name: 'Admin', domain: 'links.example.com/admin' },
		] }));
		expect(await (await call(withToken)).json()).toMatchObject({ state: 'protected', app: 'Admin' });
	});

	it('reports open when no app covers it', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [{ name: 'S', domain: 'links.example.com/s' }] }));
		expect((await (await call(withToken)).json()).state).toBe('open');
	});

	it('reports a token without Access permission', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: false }, 403));
		expect((await (await call(withToken)).json()).state).toBe('no-permission');
	});
});

describe('POST /admin/access', () => {
	it('rejects a bad email', async () => {
		expect((await call(withToken, { method: 'POST', body: { email: 'nope' } })).status).toBe(400);
	});

	it('creates an app on /admin that allows that email', async () => {
		const sent = [];
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
			sent.push({ url: String(input), method: init?.method ?? 'GET', body: init?.body && JSON.parse(init.body) });
			return init?.method === 'POST' ? json({ success: true, result: { name: 'Wicketgate admin' } }) : json({ success: true, result: [] });
		});
		const res = await call(withToken, { method: 'POST', body: { email: 'me@example.com' } });
		expect(res.status).toBe(201);
		const create = sent.find((s) => s.method === 'POST');
		expect(create.url).toBe('https://api.cloudflare.com/client/v4/accounts/acct/access/apps');
		expect(create.body).toMatchObject({
			type: 'self_hosted',
			domain: 'links.example.com/admin',
			policies: [{ decision: 'allow', include: [{ email: { email: 'me@example.com' } }] }],
		});
	});

	it('does nothing when /admin is already protected', async () => {
		const spy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [{ name: 'Mine', domain: 'links.example.com' }] }));
		const res = await call(withToken, { method: 'POST', body: { email: 'me@example.com' } });
		expect(await res.json()).toMatchObject({ state: 'protected', app: 'Mine' });
		expect(spy.mock.calls.every(([, init]) => (init?.method ?? 'GET') === 'GET')).toBe(true);
	});
});
