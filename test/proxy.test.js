import { env, exports } from 'cloudflare:workers';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import worker from '../src/worker.js';

const BASE = 'https://wicketgate.test';
const KEY = 'proxyKey_0123456789abcdefghijklmnopqrstuvw';
const ctx = { waitUntil() {}, passThroughOnException() {} };
const auth = { Authorization: 'Bearer test-admin-secret', 'Content-Type': 'application/json' };

function upstream(status, headers) {
	return vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(status === 204 ? null : 'ok', { status, headers }));
}

function proxy(path, init) {
	return worker.fetch(new Request(`${BASE}/s/${KEY}${path}`, init), env, ctx);
}

function admin(method, path, body) {
	return exports.default.fetch(`${BASE}${path}`, { method, headers: auth, body: body && JSON.stringify(body) });
}

beforeAll(async () => {
	await env.WICKETGATE_KV.put('origin:px', JSON.stringify({
		hostname: 'px.example.com', serviceTokenId: 'id', serviceTokenSecret: 'secret',
	}));
	await env.WICKETGATE_KV.put(`key:${KEY}`, JSON.stringify({ name: 'px', origin: 'px' }));
});

afterEach(() => vi.restoreAllMocks());

describe('proxy Location handling', () => {
	it('rewrites a same-origin redirect through the share link', async () => {
		upstream(302, { Location: 'https://px.example.com/web/index.html?a=1' });
		const res = await proxy('/');
		expect(res.status).toBe(302);
		expect(res.headers.get('Location')).toBe(`${BASE}/s/${KEY}/web/index.html?a=1`);
	});

	it('resolves a relative Location against the origin before rewriting', async () => {
		upstream(301, { Location: '/login' });
		const res = await proxy('/');
		expect(res.headers.get('Location')).toBe(`${BASE}/s/${KEY}/login`);
	});

	it('blocks a redirect to another host', async () => {
		upstream(302, { Location: 'https://elsewhere.example.com/' });
		const res = await proxy('/');
		expect(res.status).toBe(502);
	});

	it('strips an external Location from a 2xx', async () => {
		upstream(201, { Location: 'https://elsewhere.example.com/item/1' });
		const res = await proxy('/', { method: 'POST', body: '{}' });
		expect(res.status).toBe(201);
		expect(res.headers.get('Location')).toBeNull();
	});
});

describe('proxy header scrubbing', () => {
	it('drops client headers that would leak the share link or the client', async () => {
		const spy = upstream(200);
		await proxy('/x', { headers: { Referer: `${BASE}/s/${KEY}/`, 'X-Forwarded-For': '1.2.3.4', Cookie: 'a=b' } });
		const sent = spy.mock.calls[0][0];
		expect(sent.headers.get('Referer')).toBeNull();
		expect(sent.headers.get('X-Forwarded-For')).toBeNull();
		expect(sent.headers.get('Cookie')).toBeNull();
	});

	it('drops origin headers that identify the origin or allow caching', async () => {
		upstream(200, { 'cf-access-authenticated-user-email': 'a@b.c', ETag: '"1"', 'Last-Modified': 'x', Server: 'nginx' });
		const res = await proxy('/');
		expect(res.headers.get('cf-access-authenticated-user-email')).toBeNull();
		expect(res.headers.get('ETag')).toBeNull();
		expect(res.headers.get('Last-Modified')).toBeNull();
		expect(res.headers.get('Server')).toBeNull();
		expect(res.headers.get('Cache-Control')).toBe('no-store');
	});
});

describe('origin edits', () => {
	it('PATCH rotates the service token, keeps other fields and existing keys', async () => {
		await admin('POST', '/admin/origins', { slug: 'rot', hostname: 'rot.example.com', serviceTokenId: 'old-id', serviceTokenSecret: 'old', label: 'Rot' });
		const key = (await (await admin('POST', '/admin/keys', { origin: 'rot' })).json()).key;

		const res = await admin('PATCH', '/admin/origins/rot', { serviceTokenId: 'new-id', serviceTokenSecret: 'new' });
		expect(res.status).toBe(200);

		const stored = JSON.parse(await env.WICKETGATE_KV.get('origin:rot'));
		expect(stored).toMatchObject({ hostname: 'rot.example.com', label: 'Rot', serviceTokenId: 'new-id', serviceTokenSecret: 'new' });

		const spy = upstream(200);
		const proxied = await worker.fetch(new Request(`${BASE}/s/${key}/`), env, ctx);
		expect(proxied.status).toBe(200);
		expect(spy.mock.calls[0][0].headers.get('CF-Access-Client-Id')).toBe('new-id');
	});

	it('DELETE removes the origin and only its own keys', async () => {
		await admin('POST', '/admin/origins', { slug: 'gone', hostname: 'gone.example.com', serviceTokenId: 'i', serviceTokenSecret: 's' });
		await admin('POST', '/admin/origins', { slug: 'stay', hostname: 'stay.example.com', serviceTokenId: 'i', serviceTokenSecret: 's' });
		const gone = (await (await admin('POST', '/admin/keys', { origin: 'gone' })).json()).key;
		const stay = (await (await admin('POST', '/admin/keys', { origin: 'stay' })).json()).key;

		const res = await admin('DELETE', '/admin/origins/gone');
		expect(await res.json()).toMatchObject({ completed: true, keysDeleted: 1 });
		expect(await env.WICKETGATE_KV.get('origin:gone')).toBeNull();
		expect(await env.WICKETGATE_KV.get(`key:${gone}`)).toBeNull();
		expect(await env.WICKETGATE_KV.get(`key:${stay}`)).not.toBeNull();
	});
});
