import { defineConfig } from 'vitest/config';
import { cloudflareTest } from '@cloudflare/vitest-plugin';

export default defineConfig({
	plugins: [
		cloudflareTest({
			wrangler: { configPath: './wrangler.jsonc' },
			miniflare: {
				// wrangler.jsonc ships with KV commented out, so tests bind their own.
				kvNamespaces: ['WICKETGATE_KV'],
				bindings: {
					ADMIN_SECRET: 'test-admin-secret',
				},
			},
		}),
	],
});
