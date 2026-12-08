import { env, exports } from 'cloudflare:workers';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import worker from '../src/worker.js';

const BASE = 'https://wicketgate.test';
const KEY = 'corskey0123456789abcdefghijklmnopqrstuvwxy';

beforeAll(async () => {
	await env.WICKETGATE_KV.put('origin:cors', JSON.stringify({
		slug: 'cors', hostname: 'cors.example.com', serviceTokenId: 'id', serviceTokenSecret: 'secret',
	}));
	await env.WICKETGATE_KV.put(`key:${KEY}`, JSON.stringify({ name: 'cors', origin: 'cors' }));
});

afterEach(() => vi.restoreAllMocks());

function preflight(path, requestHeaders) {
	return exports.default.fetch(`${BASE}${path}`, {
		method: 'OPTIONS',
		headers: {
			Origin: 'https://client.example',
			'Access-Control-Request-Method': 'GET',
			'Access-Control-Request-Headers': requestHeaders,
		},
	});
}

describe('proxy CORS', () => {
	it('echoes requested custom headers on preflight', async () => {
		const res = await preflight('/s/anything', 'X-Emby-Authorization, X-Api-Key');
		expect(res.status).toBe(204);
		const allow = res.headers.get('Access-Control-Allow-Headers');
		expect(allow).toContain('X-Emby-Authorization');
		expect(allow).toContain('X-Api-Key');
		expect(res.headers.get('Vary')).toContain('Access-Control-Request-Headers');
	});

	it('falls back to the default for a malformed request-headers value', async () => {
		for (const bad of ['X-Api-Key, X-Bad\x7f', `X-${'a'.repeat(1024)}`]) {
			const res = await preflight('/s/anything', bad);
			expect(res.headers.get('Access-Control-Allow-Headers')).toBe('Authorization, Content-Type');
		}
	});

	it('exposes the response headers left after scrubbing', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('partial', {
			status: 206,
			headers: { 'Content-Range': 'bytes 0-6/100', 'X-Custom': 'yes', 'Set-Cookie': 'a=b', Server: 'origin' },
		}));
		const res = await worker.fetch(new Request(`${BASE}/s/${KEY}/file`), env, {});
		expect(res.status).toBe(206);
		const exposed = res.headers.get('Access-Control-Expose-Headers').split(', ');
		expect(exposed).toContain('content-range');
		expect(exposed).toContain('x-custom');
		expect(exposed).not.toContain('set-cookie');
		expect(exposed).not.toContain('server');
		expect(exposed).not.toContain('*');
		expect(exposed.some((h) => h.startsWith('access-control-'))).toBe(false);
	});

	it('keeps admin preflight same-origin', async () => {
		const res = await preflight('/admin/keys', 'X-Api-Key');
		expect(res.headers.get('Access-Control-Allow-Origin')).toBe(BASE);
	});
});
