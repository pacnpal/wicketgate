<script>
	import Icon from '../lib/Icon.svelte';
	import { app, api, toast, refresh, confirmAction, relative, fullDate } from '../lib/store.svelte.js';

	const linkCount = $derived.by(() => {
		const c = Object.create(null); // a slug like 'constructor' must not hit Object.prototype
		for (const k of app.keys) c[k.origin] = (c[k.origin] || 0) + 1;
		return c;
	});

	function edit(o) {
		app.originForm = { open: true, editing: o, prefill: null };
	}

	async function remove(o) {
		const n = linkCount[o.slug] || 0;
		const ok = await confirmAction({
			title: `Remove “${o.label || o.slug}”?`,
			body:
				(app.keysMore
					? 'Every link for it stops working too, and they’re deleted. '
					: n > 0
						? `Its ${n === 1 ? 'link stops' : `${n} links stop`} working too, and ${n === 1 ? "it's" : "they're"} deleted. `
						: 'No links point at it. ') + 'To change its hostname or service token, use Edit instead.',
			action: 'Remove origin',
		});
		if (!ok) return;
		try {
			// A big namespace is deleted in rounds: the Worker answers 202 with a cursor to resume from.
			let res = await api('DELETE', '/admin/origins/' + encodeURIComponent(o.slug));
			for (let i = 0; res.status === 202 && i < 50; i++) {
				res = await api('DELETE', '/admin/origins/' + encodeURIComponent(o.slug), { resumeCursor: res.data.resumeCursor });
			}
			toast(`Removed “${o.label || o.slug}”`);
		} catch (e) {
			toast(e.message, 'error');
		}
		await refresh();
	}
</script>

<div class="page">
	{#if app.originsMore}
		<p class="notice"><Icon name="alert" size={16} />Showing the first {app.origins.length} origins. To manage the rest, use the Cloudflare KV dashboard or the wrangler CLI.</p>
	{/if}

	{#if !app.loaded}
		<div class="panel loading" aria-busy="true" aria-label="Loading origins">
			{#each [1, 2, 3] as i (i)}<span class="skeleton"></span>{/each}
		</div>
	{:else if app.origins.length === 0}
		<div class="panel empty">
			<h2>No origins yet</h2>
			<p class="muted">
				An origin is one service behind your tunnel: its public hostname and the Access service token Wicketgate sends
				for it. Add one by hand, or let Discover list your tunnel hostnames.
			</p>
			<div class="row">
				<button class="btn primary" type="button" onclick={() => (app.originForm = { open: true, editing: null, prefill: null })}><Icon name="plus" /> Add origin</button>
				<a class="btn" href="#/discover"><Icon name="discover" /> Discover hostnames</a>
			</div>
		</div>
	{:else}
		<ul class="list panel">
			{#each app.origins as o (o.slug)}
				{@const n = linkCount[o.slug] || 0}
				<li>
					<div class="main">
						<span class="label">{o.label || o.slug}</span>
						<span class="host mono">{o.hostname}</span>
					</div>
					<span class="slug mono" title="Slug">{o.slug}</span>
					<a class="links" href="#/keys?origin={encodeURIComponent(o.slug)}">{n} {n === 1 ? 'link' : 'links'}</a>
					<time class="muted when" datetime={o.created} title={fullDate(o.created)}>{o.created ? `Added ${relative(o.created)}` : ''}</time>
					<div class="actions">
						<button class="btn small" type="button" onclick={() => edit(o)}><Icon name="edit" size={16} /> Edit</button>
						<button class="btn quiet small danger-text" type="button" onclick={() => remove(o)}>Remove</button>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</div>

<style>
	.page { display: grid; gap: 1rem; }
	.list { list-style: none; margin: 0; padding: 0; }
	.list li {
		display: grid;
		grid-template-columns: minmax(0, 1fr) 9rem 5rem 9rem auto;
		align-items: center; gap: 1rem;
		padding: 0.85rem 0.75rem 0.85rem 1.1rem;
	}
	.list li + li { border-top: 1px solid var(--line); }
	.main { display: grid; min-width: 0; }
	.label { font-weight: 620; }
	.host { color: var(--muted); overflow-wrap: anywhere; }
	.slug { justify-self: start; padding: 0.1rem 0.45rem; border-radius: 0.3rem; background: var(--panel); color: var(--muted); font-size: 0.8125rem; }
	.links { font-size: 0.875rem; font-weight: 560; color: var(--ink); text-decoration-color: var(--line-strong); }
	.links:hover { text-decoration-color: currentColor; }
	.when { font-size: 0.875rem; }
	.actions { display: flex; gap: 0.25rem; justify-content: end; }

	.empty { display: grid; justify-items: start; gap: 0.6rem; padding: 1.5rem; }
	.empty p { max-width: 60ch; }
	.row { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.4rem; }
	.loading { display: grid; gap: 1.1rem; padding: 1.25rem; }

	@media (max-width: 60rem) {
		.list li { grid-template-columns: minmax(0, 1fr) auto; row-gap: 0.4rem; }
		.slug, .when { display: none; }
		.links { justify-self: end; }
		.actions { grid-column: 1 / -1; justify-content: start; margin-left: -0.6rem; }
	}
</style>
