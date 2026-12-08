import { env } from 'cloudflare:workers';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import worker from '../src/worker.js';

const BASE = 'https://wicketgate.test';
const KEY = 'wsTestKey_0123456789abcdefghijklmnopqrstuv';
const ctx = { waitUntil() {}, passThroughOnException() {} };

function upgradeRequest(key) {
	return new Request(`${BASE}/s/${key}/api/websocket`, {
		headers: { Upgrade: 'websocket', Connection: 'Upgrade', Cookie: 'session=abc' },
	});
}

function stubUpstream() {
	const pair = new WebSocketPair();
	const [client, server] = Object.values(pair);
	const spy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
		new Response(null, { status: 101, webSocket: client }));
	return { spy, server };
}

beforeAll(async () => {
	await env.WICKETGATE_KV.put('origin:ws', JSON.stringify({
		hostname: 'ha.example.com', serviceTokenId: 'tok-id', serviceTokenSecret: 'tok-secret',
	}));
	await env.WICKETGATE_KV.put(`key:${KEY}`, JSON.stringify({ name: 'ws', origin: 'ws' }));
});

afterEach(() => vi.restoreAllMocks());

describe('websocket proxy', () => {
	it('passes a 101 upgrade through with the upstream socket', async () => {
		stubUpstream();
		const res = await worker.fetch(upgradeRequest(KEY), env, ctx);
		expect(res.status).toBe(101);
		expect(res.webSocket).toBeTruthy();
	});

	it('sends the service token and upgrade headers upstream, without cookies', async () => {
		const { spy } = stubUpstream();
		await worker.fetch(upgradeRequest(KEY), env, ctx);
		expect(spy).toHaveBeenCalledOnce();
		const sent = spy.mock.calls[0][0];
		expect(new URL(sent.url).hostname).toBe('ha.example.com');
		expect(sent.headers.get('CF-Access-Client-Id')).toBe('tok-id');
		expect(sent.headers.get('CF-Access-Client-Secret')).toBe('tok-secret');
		expect(sent.headers.get('Upgrade')).toBe('websocket');
		expect(sent.headers.get('Cookie')).toBeNull();
	});

	it('denies an upgrade with a bad key before calling upstream', async () => {
		const { spy } = stubUpstream();
		const res = await worker.fetch(upgradeRequest('nope_0123456789abcdefghijklmnopqrstuvwxyzAB'), env, ctx);
		expect(res.status).toBe(403);
		expect(spy).not.toHaveBeenCalled();
	});

	it('fails closed with 502 when upstream sends 101 without a socket', async () => {
		vi.spyOn(globalThis, 'fetch').mockImplementation(async () => {
			const res = new Response(null);
			Object.defineProperty(res, 'status', { value: 101 });
			return res;
		});
		const res = await worker.fetch(upgradeRequest(KEY), env, ctx);
		expect(res.status).toBe(502);
	});

	it('delivers messages from the client socket to the upstream end', async () => {
		const { server } = stubUpstream();
		server.accept();
		const received = new Promise((resolve) => server.addEventListener('message', (e) => resolve(e.data)));
		const res = await worker.fetch(upgradeRequest(KEY), env, ctx);
		res.webSocket.accept();
		res.webSocket.send('hello');
		expect(await received).toBe('hello');
	});
});
