import { defineConfig } from 'vitest/config';
import { cloudflareTest } from '@cloudflare/vitest-pool-workers';

export default defineConfig({
	plugins: [
		cloudflareTest({
			wrangler: { configPath: './wrangler.jsonc' },
			miniflare: {
				// wrangler.jsonc ships with KV commented out, so tests bind their own.
				kvNamespaces: ['WICKETGATE_KV'],
				bindings: {
					ADMIN_SECRET: 'test-admin-secret',
					// Overrides the shipped "true" so tests hit the auth path. #15 fixes the default.
					ALLOW_UNAUTH_ADMIN: 'false',
				},
			},
		}),
	],
});
