<script>
	import { untrack } from 'svelte';
	import Icon from '../lib/Icon.svelte';
	import Ticket from '../lib/Ticket.svelte';
	import {
		app, keyStatus, copyLink, revokeKey, originLabel,
	} from '../lib/store.svelte.js';

	// App remounts this page when the hash changes, so the query only seeds the filters.
	let { params } = $props();
	const seed = untrack(() => params);

	let query = $state('');
	let originFilter = $state(seed.get('origin') || '');
	let statusFilter = $state(seed.get('status') || 'all');
	let sort = $state({ by: 'created', dir: -1 });

	const STATUSES = [
		{ value: 'all', label: 'All' },
		{ value: 'live', label: 'Live' },
		{ value: 'expiring', label: 'Expiring' },
		{ value: 'expired', label: 'Expired' },
	];

	const SORTERS = {
		name: (k) => (k.name || '').toLowerCase(),
		origin: (k) => originLabel(k.origin).toLowerCase(),
		created: (k) => Date.parse(k.created || 0),
		// No expiry sorts after every date.
		expires: (k) => (k.expires ? Date.parse(k.expires) : Infinity),
	};

	const rows = $derived.by(() => {
		const q = query.trim().toLowerCase();
		const pick = SORTERS[sort.by];
		return app.keys
			.filter((k) => !originFilter || k.origin === originFilter)
			.filter((k) => statusFilter === 'all' || keyStatus(k) === statusFilter)
			.filter(
				(k) =>
					!q ||
					(k.name || '').toLowerCase().includes(q) ||
					originLabel(k.origin).toLowerCase().includes(q) ||
					k.key.toLowerCase().startsWith(q),
			)
			.sort((a, b) => {
				const x = pick(a);
				const y = pick(b);
				return (x < y ? -1 : x > y ? 1 : 0) * sort.dir;
			});
	});

	const filtered = $derived(query.trim() !== '' || originFilter !== '' || statusFilter !== 'all');

	const SORT_CHOICES = [
		{ value: 'created:-1', label: 'Newest first' },
		{ value: 'created:1', label: 'Oldest first' },
		{ value: 'name:1', label: 'Name, A to Z' },
		{ value: 'origin:1', label: 'Service, A to Z' },
		{ value: 'expires:1', label: 'Expires soonest' },
	];

	function pickSort(e) {
		const [by, dir] = e.currentTarget.value.split(':');
		sort = { by, dir: Number(dir) };
	}

	function clearFilters() {
		query = '';
		originFilter = '';
		statusFilter = 'all';
	}
</script>

<div class="page">
	<div class="toolbar">
		<label class="search">
			<Icon name="search" size={16} />
			<span class="sr-only">Search links</span>
			<input type="search" bind:value={query} placeholder="Search by name, service or serial" />
		</label>
		<label>
			<span class="sr-only">Service</span>
			<select bind:value={originFilter}>
				<option value="">All services</option>
				{#each app.origins as o (o.slug)}
					<option value={o.slug}>{o.label || o.slug}</option>
				{/each}
			</select>
		</label>
		<div class="segmented" role="radiogroup" aria-label="Status">
			{#each STATUSES as s (s.value)}
				<label><input type="radio" name="status" value={s.value} bind:group={statusFilter} />{s.label}</label>
			{/each}
		</div>
	</div>

	{#if app.keysMore}
		<p class="notice"><Icon name="alert" size={16} />Showing the first {app.keys.length} links. To manage the rest, use the Cloudflare KV dashboard or the wrangler CLI.</p>
	{/if}

	{#if !app.loaded}
		<div class="panel loading" aria-busy="true" aria-label="Loading links">
			{#each [1, 2, 3, 4] as i (i)}<span class="skeleton"></span>{/each}
		</div>
	{:else if app.keys.length === 0}
		<div class="panel empty">
			<h2>No links yet</h2>
			<p class="muted">Each link opens one service for one person or device. Make one, send it, and revoke it whenever you like.</p>
			<button class="btn primary" type="button" onclick={() => (app.newLink = { open: true })}><Icon name="ticket" /> New link</button>
		</div>
	{:else if rows.length === 0}
		<div class="panel empty">
			<h2>Nothing matches</h2>
			<p class="muted">No link fits these filters.</p>
			<button class="btn" type="button" onclick={clearFilters}>Clear filters</button>
		</div>
	{:else}
		<div class="listbar">
			<p class="count muted" aria-live="polite">
				{rows.length}
				{rows.length === 1 ? 'link' : 'links'}{filtered ? ` of ${app.keys.length}` : ''}
			</p>
			<label class="sort-menu">
				<span class="sr-only">Sort links</span>
				<select value={`${sort.by}:${sort.dir}`} onchange={pickSort}>
					{#each SORT_CHOICES as c (c.value)}
						<option value={c.value}>{c.label}</option>
					{/each}
				</select>
			</label>
		</div>

		<ul class="tickets">
			{#each rows as k (k.key)}
				<li>
					<Ticket {k}>
						{#snippet actions()}
							<button class="btn small" type="button" onclick={() => copyLink(k.key)}><Icon name="copy" size={16} /> Copy</button>
							<button class="btn quiet small danger-text" type="button" onclick={() => revokeKey(k)}>Revoke</button>
						{/snippet}
					</Ticket>
				</li>
			{/each}
		</ul>
	{/if}
</div>

<style>
	.page { display: grid; gap: 1rem; }

	.toolbar { display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; }
	.search { position: relative; flex: 1 1 16rem; color: var(--muted); }
	.search :global(svg) { position: absolute; left: 0.75rem; top: 50%; translate: 0 -50%; pointer-events: none; }
	.search input { padding-left: 2.2rem; }
	.toolbar select { width: auto; min-width: 10rem; }

	.listbar { display: flex; align-items: center; justify-content: space-between; gap: 0.6rem; }
	.count { font-size: 0.875rem; }
	.sort-menu select { width: auto; }

	.tickets { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(22rem, 100%), 1fr)); list-style: none; margin: 0; padding: 0; gap: 0.75rem; }

	.empty { display: grid; justify-items: start; gap: 0.6rem; padding: 1.5rem; }
	.empty p { max-width: 55ch; }
	.loading { display: grid; gap: 1.1rem; padding: 1.25rem; }

	@media (max-width: 48rem) {
		.toolbar select { flex: 1 1 auto; }
		.segmented { width: 100%; }
		.segmented label { flex: 1 1 0; justify-content: center; }
	}
</style>
