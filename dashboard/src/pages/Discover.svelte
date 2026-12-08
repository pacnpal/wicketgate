<script>
	import Icon from '../lib/Icon.svelte';
	import { app, api } from '../lib/store.svelte.js';

	let state = $state('idle'); // idle | loading | done | error
	let hostnames = $state([]);
	let warnings = $state([]);
	let error = $state('');
	// 400: the secrets are missing. 403: Cloudflare refused them. Retrying fixes neither.
	let errorStatus = $state(0);
	const needsSetup = $derived(errorStatus === 400 || errorStatus === 403);

	async function scan() {
		state = 'loading';
		error = '';
		errorStatus = 0;
		try {
			const { data } = await api('GET', '/admin/discover');
			// A tunnel can route one hostname by path, and two tunnels can share one. List it once.
			const seen = new Set();
			hostnames = (data.hostnames ?? []).filter((h) => !seen.has(h.hostname) && seen.add(h.hostname));
			warnings = data.warnings ?? [];
			state = 'done';
		} catch (e) {
			error = e.message;
			errorStatus = e.status;
			state = 'error';
		}
	}

	function add(h) {
		app.originForm = {
			open: true,
			editing: null,
			prefill: { slug: h.suggestedSlug, hostname: h.hostname, label: h.hostname.split('.')[0] },
		};
	}

	const fresh = $derived(hostnames.filter((h) => !h.configured).length);
</script>

<div class="page">
	<div class="intro">
		<p class="muted">
			Reads the public hostnames of your Cloudflare Tunnels, so you can add one as an origin without typing it. Needs the
			<code>CF_API_TOKEN</code> and <code>CF_ACCOUNT_ID</code> Worker secrets.
		</p>
		<button class="btn primary" type="button" onclick={scan} disabled={state === 'loading'}>
			<Icon name={state === 'done' ? 'refresh' : 'discover'} />
			{state === 'loading' ? 'Scanning tunnels…' : state === 'done' ? 'Scan again' : 'Scan tunnels'}
		</button>
	</div>

	{#each warnings as w, i (i)}
		<p class="notice"><Icon name="alert" size={16} />{w}</p>
	{/each}

	{#if state === 'loading'}
		<div class="panel loading" aria-busy="true" aria-label="Scanning tunnels">
			{#each [1, 2, 3] as i (i)}<span class="skeleton"></span>{/each}
		</div>
	{:else if state === 'error'}
		<div class="notice error" role="alert">
			<Icon name="alert" size={16} />
			<div>
				{#if needsSetup}
					<p>{errorStatus === 400 ? 'Discovery isn’t set up yet.' : 'Cloudflare refused the API token or account ID.'}</p>
					<p>Set both secrets from your copy of the repo, then scan again:</p>
					<pre class="fix"><code>npx wrangler secret put CF_API_TOKEN
npx wrangler secret put CF_ACCOUNT_ID</code></pre>
					<p>The token needs <strong>Account, Cloudflare Tunnel, Read</strong>. The README's Set secrets step walks through making one.</p>
				{:else}
					<p>{error}</p>
					<button class="btn small retry" type="button" onclick={scan}>Try again</button>
				{/if}
			</div>
		</div>
	{:else if state === 'done' && hostnames.length === 0}
		<div class="panel empty">
			<h2>No tunnel hostnames found</h2>
			<p class="muted">Add a public hostname to a tunnel in Zero Trust under Networks, Tunnels, then scan again.</p>
		</div>
	{:else if state === 'done'}
		<p class="muted count">{hostnames.length} {hostnames.length === 1 ? 'hostname' : 'hostnames'}, {fresh} not added yet</p>
		<ul class="list panel">
			{#each hostnames as h (h.hostname)}
				<li>
					<div class="main">
						<span class="host">{h.hostname}</span>
						<span class="muted tunnel">Tunnel {h.tunnelName}</span>
					</div>
					{#if h.configured}
						<span class="badge live"><Icon name="check" size={14} /> Added</span>
					{:else}
						<button class="btn small" type="button" onclick={() => add(h)}><Icon name="plus" size={16} /> Add as origin</button>
					{/if}
				</li>
			{/each}
		</ul>
	{/if}
</div>

<style>
	.page { display: grid; gap: 1rem; }
	.intro { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 1rem 2rem; }
	.intro p { max-width: 62ch; }
	.count { font-size: 0.875rem; }
	.list { list-style: none; margin: 0; padding: 0; }
	.list li { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 0.75rem 0.75rem 0.75rem 1.1rem; }
	.list li + li { border-top: 1px solid var(--line); }
	.main { display: grid; min-width: 0; }
	.host { font-weight: 600; overflow-wrap: anywhere; }
	.tunnel { font-size: 0.875rem; }
	.retry { margin-top: 0.5rem; }
	.error p + p, .error p + pre, .error pre + p { margin-top: 0.5rem; }
	.fix { margin: 0; padding: 0.5rem 0.7rem; border-radius: 0.375rem; background: var(--surface); color: var(--ink); font-family: var(--mono); font-size: 0.8125rem; overflow-x: auto; }
	.empty { display: grid; gap: 0.4rem; padding: 1.5rem; }
	.loading { display: grid; gap: 1.1rem; padding: 1.25rem; }
</style>
