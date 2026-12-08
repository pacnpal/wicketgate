import { defineConfig } from 'vitest/config';
import { cloudflareTest } from '@cloudflare/vitest-plugin';

export default defineConfig({
	plugins: [
		cloudflareTest({
			wrangler: { configPath: './wrangler.jsonc' },
			miniflare: {
				// wrangler.jsonc's KV binding has no id, so tests bind their own in-memory one.
				kvNamespaces: ['WICKETGATE_KV'],
				bindings: {
					ADMIN_SECRET: 'test-admin-secret',
				},
			},
		}),
	],
});
