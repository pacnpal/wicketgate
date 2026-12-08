<script>
	import Icon from './Icon.svelte';
	import { app, api, toast, confirmAction } from './store.svelte.js';

	const TOKENS_URL = 'https://dash.cloudflare.com/profile/api-tokens';
	const ZERO_TRUST_URL = 'https://one.dash.cloudflare.com/';

	let status = $state(null);
	let loadError = $state('');
	let email = $state('');
	let busy = $state(false);
	let formError = $state('');

	async function load() {
		loadError = '';
		try {
			status = (await api('GET', '/admin/access')).data;
		} catch (e) {
			loadError = e.message;
		}
	}
	load();

	async function protect(event) {
		event.preventDefault();
		formError = '';
		const ok = await confirmAction({
			title: 'Put the dashboard behind Access?',
			body: `Only ${email} will be able to open ${status.path}. If that address is wrong, you can fix the policy in Cloudflare Zero Trust.`,
			action: 'Protect',
			tone: 'primary',
		});
		if (!ok) return;
		busy = true;
		try {
			status = (await api('POST', '/admin/access', { email })).data;
			toast('Access is on. Next time you open the dashboard, Cloudflare asks for your email.');
		} catch (e) {
			formError = e.message;
		} finally {
			busy = false;
		}
	}
</script>

{#if loadError}
	<section class="panel access" aria-labelledby="access-h">
		<h2 id="access-h">Cloudflare Access</h2>
		<p class="muted">Couldn't check Access. {loadError}</p>
		<button class="btn small" type="button" onclick={load}>Try again</button>
	</section>
{:else if status?.state === 'protected'}
	<section class="panel access done" aria-labelledby="access-h">
		<Icon name="shield" size={20} />
		<p id="access-h"><strong>The dashboard is behind Cloudflare Access.</strong> <span class="muted">“{status.app}” guards <code>{status.path}</code>.
			{status.coversShareLinks
				? 'Access asks for sign-in on share links too, so people opening one have to sign in.'
				: 'Share links stay open.'}</span></p>
	</section>
{:else if status}
	<section class={['panel', 'access', ((status.state === 'open' && !app.authRequired) || status.state === 'unverified') && 'urgent']} aria-labelledby="access-h">
		<h2 id="access-h"><Icon name="shield" size={20} /> Put the dashboard behind Cloudflare Access</h2>

		{#if status.state === 'open'}
			<p class="muted">
				{app.authRequired
					? 'Right now only the admin secret guards it. Access adds a sign-in with your email in front of it.'
					: 'Right now anyone with the address can open it. Access adds a sign-in with your email.'}
				It covers <code>{status.path}</code> only, so it doesn't change who can open share links.
			</p>
			<form onsubmit={protect}>
				<label class="field">
					<span>Your email</span>
					<input type="email" bind:value={email} required maxlength="254" autocomplete="email" placeholder="you@example.com" aria-invalid={formError ? 'true' : undefined} />
				</label>
				<button class="btn primary" type="submit" disabled={busy || !email}>
					<Icon name="shield" /> {busy ? 'Protecting…' : 'Protect'}
				</button>
			</form>
			{#if formError}<p class="notice error" role="alert">{formError}</p>{/if}
		{:else if status.state === 'unverified'}
			<p class="muted">
				The Access app <strong>“{status.app}”</strong> lets people reach <code>{status.path}</code> without signing in, through a Bypass rule, an Everyone rule or a public path override.
				Change that app in Cloudflare Zero Trust, then check again.
			</p>
			<p class="actions">
				<a class="btn small" href={ZERO_TRUST_URL} target="_blank" rel="noopener noreferrer">Open Zero Trust <Icon name="arrow" size={16} /></a>
				<button class="btn small" type="button" onclick={load}>Check again</button>
			</p>
		{:else if status.state === 'workers-dev'}
			<p class="muted">Access can't protect a workers.dev address. Open the dashboard on your own domain to set it up. Here, the admin secret always applies.</p>
		{:else if status.state === 'no-token' || status.state === 'no-permission'}
			<p class="muted">
				{status.state === 'no-token'
					? 'To do it from here, Wicketgate needs an API token saved as the CF_API_TOKEN secret.'
					: 'Your API token can’t manage Access yet.'}
				Give the token the permission <strong>Account, Access: Apps and Policies, Edit</strong>.
			</p>
			<p><a class="btn small" href={TOKENS_URL} target="_blank" rel="noopener noreferrer">Edit API tokens <Icon name="arrow" size={16} /></a></p>
		{:else}
			<p class="muted">{status.message}</p>
			<button class="btn small" type="button" onclick={load}>Try again</button>
		{/if}
	</section>
{/if}

<style>
	.access { display: grid; gap: 0.75rem; padding: 1.25rem; }
	.access h2 { display: flex; align-items: center; gap: 0.5rem; }
	.access p { max-width: 62ch; }
	.urgent { border-color: var(--warn); }
	.done { grid-template-columns: auto minmax(0, 1fr); align-items: center; padding: 0.9rem 1.25rem; }
	.done :global(svg) { color: var(--action); }
	form { display: flex; flex-wrap: wrap; align-items: end; gap: 0.5rem; }
	form .field { flex: 1 1 16rem; max-width: 24rem; }
	.actions { display: flex; flex-wrap: wrap; gap: 0.5rem; }
	code { font-size: 0.875em; overflow-wrap: anywhere; }
</style>
