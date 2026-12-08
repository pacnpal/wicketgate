import { env } from 'cloudflare:workers';
import { createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, describe, expect, it, vi } from 'vitest';
import worker from '../src/worker.js';

const URL_DISCOVER = 'https://wicketgate.test/admin/discover';
const auth = { Authorization: 'Bearer test-admin-secret' };
const secrets = { CF_API_TOKEN: 'test-token', CF_ACCOUNT_ID: 'test-account' };

async function discover(testEnv) {
	const ctx = createExecutionContext();
	const res = await worker.fetch(new Request(URL_DISCOVER, { headers: auth }), testEnv, ctx);
	await waitOnExecutionContext(ctx);
	return res;
}

function json(body, status = 200) {
	return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

afterEach(() => vi.restoreAllMocks());

describe('GET /admin/discover', () => {
	it('returns 400 JSON when the CF secrets are missing', async () => {
		const res = await discover({ ...env, CF_API_TOKEN: undefined, CF_ACCOUNT_ID: undefined });
		expect(res.status).toBe(400);
		const body = await res.json();
		expect(body.error).toContain('CF_API_TOKEN');
		expect(body.error).toContain('CF_ACCOUNT_ID');
	});

	it('lists tunnel hostnames, flags configured ones and hides ingress services', async () => {
		await env.WICKETGATE_KV.put('origin:app', JSON.stringify({ hostname: 'app.example.com' }));
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
			const url = String(input);
			expect(init.headers.Authorization).toBe('Bearer test-token');
			expect(url).toContain('/accounts/test-account/');
			if (url.includes('/configurations')) {
				return json({
					success: true,
					result: {
						config: {
							ingress: [
								{ hostname: 'app.example.com', service: 'http://10.0.0.5:8080' },
								{ hostname: 'new.example.com', service: 'http://10.0.0.6:9000' },
								{ service: 'http_status:404' },
							],
						},
					},
				});
			}
			return json({ success: true, result: [{ id: 't1', name: 'home' }], result_info: { total_pages: 1 } });
		});

		const res = await discover({ ...env, ...secrets });
		expect(res.status).toBe(200);
		const text = await res.text();
		expect(text).not.toContain('service');
		expect(text).not.toContain('10.0.0.');
		const { hostnames } = JSON.parse(text);
		expect(hostnames).toHaveLength(2);
		expect(hostnames).toContainEqual(expect.objectContaining({ hostname: 'app.example.com', configured: true }));
		expect(hostnames).toContainEqual(expect.objectContaining({ hostname: 'new.example.com', configured: false }));
	});

	it('returns 403 JSON when the Cloudflare API rejects the token', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ success: false }, 401));
		const res = await discover({ ...env, ...secrets });
		expect(res.status).toBe(403);
		expect(await res.json()).toHaveProperty('error');
	});
});
