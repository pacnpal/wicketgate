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
		expect(await (await call(withToken)).json()).toMatchObject({ state: 'protected', app: 'Admin', coversShareLinks: false });
	});

	it.each([
		['a Bypass policy', { decision: 'bypass', include: [{ everyone: {} }] }],
		['an Allow Everyone policy', { decision: 'allow', include: [{ everyone: {} }] }],
	])('doesn’t count an app with %s as protection', async (_, policy) => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [
			{ name: 'Open door', domain: 'links.example.com', policies: [policy] },
			{ name: 'Admin', domain: 'links.example.com/admin', policies: [{ decision: 'allow', include: [{ email: { email: 'me@example.com' } }] }] },
		] }));
		expect(await (await call(withToken)).json()).toMatchObject({ state: 'unverified', app: 'Open door' });
	});

	it('counts an app whose only Everyone rule is Deny', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [
			{ name: 'Locked', domain: 'links.example.com/admin', policies: [{ decision: 'deny', include: [{ everyone: {} }] }] },
		] }));
		expect((await (await call(withToken)).json()).state).toBe('protected');
	});

	it.each(['links.example.com/adm*/keys', 'links.example.com/*/keys'])('flags a Bypass app on the wildcard path %s', async (domain) => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [
			{ name: 'Site', domain: 'links.example.com', policies: [{ decision: 'allow', include: [{ email: { email: 'me@example.com' } }] }] },
			{ name: 'Wild', domain, policies: [{ decision: 'bypass', include: [{ everyone: {} }] }] },
		] }));
		expect(await (await call(withToken)).json()).toMatchObject({ state: 'unverified', app: 'Wild' });
	});

	it('flags a Bypass app on a deeper /admin path', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [
			{ name: 'Admin', domain: 'links.example.com/admin', policies: [{ decision: 'allow', include: [{ email: { email: 'me@example.com' } }] }] },
			{ name: 'Keys hole', domain: 'links.example.com/admin/keys', policies: [{ decision: 'bypass', include: [{ everyone: {} }] }] },
		] }));
		expect(await (await call(withToken)).json()).toMatchObject({ state: 'unverified', app: 'Keys hole' });
	});

	it.each(['/admin/*', '/*', '/adm*'])('flags a public override on %s', async (path_pattern) => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [{
			name: 'Site', domain: 'links.example.com',
			destinations: [{ type: 'public', uri: 'links.example.com', overrides: [{ behavior: 'public', path_pattern }] }],
			policies: [{ decision: 'allow', include: [{ email: { email: 'me@example.com' } }] }],
		}] }));
		expect(await (await call(withToken)).json()).toMatchObject({ state: 'unverified', app: 'Site' });
	});

	it('ignores a public override outside /admin, and knows it frees share links', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [{
			name: 'Site', domain: 'links.example.com',
			destinations: [{ type: 'public', uri: 'links.example.com', overrides: [{ behavior: 'public', path_pattern: '/s/*' }] }],
		}] }));
		expect(await (await call(withToken)).json()).toMatchObject({ state: 'protected', app: 'Site', coversShareLinks: false });
	});

	it('ignores a /s/* public override on another hostname of the same app', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [{
			name: 'Site', domain: 'links.example.com',
			destinations: [
				{ type: 'public', uri: 'links.example.com' },
				{ type: 'public', uri: 'other.example.com', overrides: [{ behavior: 'public', path_pattern: '/s/*' }] },
			],
		}] }));
		expect((await (await call(withToken)).json()).coversShareLinks).toBe(true);
	});

	it('keeps the share-link warning for a partial /s/ override', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [{
			name: 'Site', domain: 'links.example.com',
			destinations: [{ type: 'public', uri: 'links.example.com', overrides: [{ behavior: 'public', path_pattern: '/s/abc*' }] }],
		}] }));
		expect((await (await call(withToken)).json()).coversShareLinks).toBe(true);
	});

	it.each([
		['an /s/* app that asks for sign-in', [{ name: 'Links', domain: 'links.example.com/s/*' }], true],
		['a Bypass /s/* app under a whole-host app', [{ name: 'Site', domain: 'links.example.com' }, { name: 'Open links', domain: 'links.example.com/s/*', policies: [{ decision: 'bypass', include: [{ everyone: {} }] }] }], false],
		['an Allow Everyone /s/* app, which still asks for sign-in', [{ name: 'Links', domain: 'links.example.com/s/*', policies: [{ decision: 'allow', include: [{ everyone: {} }] }] }], true],
		['a Bypass Everyone /s/* app that requires an IP range', [{ name: 'Links', domain: 'links.example.com/s/*', policies: [{ decision: 'bypass', include: [{ everyone: {} }], require: [{ ip: { ip: '203.0.113.0/24' } }] }] }], true],
	])('reads share links right with %s', async (_, extra, expected) => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [{ name: 'Admin', domain: 'links.example.com/admin' }, ...extra] }));
		expect((await (await call(withToken)).json()).coversShareLinks).toBe(expected);
	});

	it('says share links need sign-in when any app guards the whole host', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [
			{ name: 'Admin', domain: 'links.example.com/admin' },
			{ name: 'Site', domain: 'links.example.com/*' },
		] }));
		expect(await (await call(withToken)).json()).toMatchObject({ state: 'protected', app: 'Admin', coversShareLinks: true });
	});

	it('keeps the share-link warning when a separate /s/* app bypasses only an IP range', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [
			{ name: 'Admin', domain: 'links.example.com/admin' },
			{ name: 'Shares', domain: 'links.example.com/s/*', policies: [{ decision: 'bypass', include: [{ ip: { ip: '203.0.113.0/24' } }] }] },
		] }));
		expect((await (await call(withToken)).json()).coversShareLinks).toBe(true);
	});

	it('doesn’t count /admin/* alone, since it leaves bare /admin out', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [{ name: 'Sub', domain: 'links.example.com/admin/*' }] }));
		expect((await (await call(withToken)).json()).state).toBe('open');
	});

	it('treats a 200 that isn’t JSON as an error', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('<html>oops</html>', { status: 200 }));
		expect((await (await call(withToken)).json()).state).toBe('error');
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

	it('reports share links that a separate /s/* app already guards', async () => {
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (_, init) => init?.method === 'POST'
			? json({ success: true, result: { name: 'Wicketgate admin' } })
			: json({ success: true, result: [{ name: 'Shares', domain: 'links.example.com/s/*' }] }));
		const res = await call(withToken, { method: 'POST', body: { email: 'me@example.com' } });
		expect(res.status).toBe(201);
		expect((await res.json()).coversShareLinks).toBe(true);
	});

	it('does nothing when /admin is already protected', async () => {
		const spy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [{ name: 'Mine', domain: 'links.example.com' }] }));
		const res = await call(withToken, { method: 'POST', body: { email: 'me@example.com' } });
		expect(await res.json()).toMatchObject({ state: 'protected', app: 'Mine' });
		expect(spy.mock.calls.every(([, init]) => (init?.method ?? 'GET') === 'GET')).toBe(true);
	});

	it('refuses, without creating anything, when a covering app lets anyone in', async () => {
		const spy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: true, result: [
			{ name: 'Open door', domain: 'links.example.com/admin/*', policies: [{ decision: 'bypass', include: [{ everyone: {} }] }] },
		] }));
		const res = await call(withToken, { method: 'POST', body: { email: 'me@example.com' } });
		expect(res.status).toBe(409);
		expect((await res.json()).error).toContain('Open door');
		expect(spy.mock.calls.every(([, init]) => (init?.method ?? 'GET') === 'GET')).toBe(true);
	});
});
