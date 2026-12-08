import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// The dashboard is a static app in dashboard/. The Worker serves the build from dist/admin
// through the ASSETS binding (see wrangler.jsonc), so it lives under /admin/.
export default defineConfig({
	root: 'dashboard',
	base: '/admin/',
	plugins: [svelte()],
	build: {
		outDir: '../dist/admin',
		emptyOutDir: true,
	},
	server: {
		// `npm run dev:ui` serves the dashboard with hot reload. API calls and share links go to `wrangler dev`.
		proxy: { '^/admin/(auth-mode|origins|keys|discover|access)': 'http://localhost:8787', '/s/': 'http://localhost:8787' },
	},
});
