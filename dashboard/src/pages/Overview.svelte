<script>
	import Icon from '../lib/Icon.svelte';
	import Ticket from '../lib/Ticket.svelte';
	import AccessCard from '../lib/AccessCard.svelte';
	import { app, keyStatus, copyLink, relative, fullDate, originLabel } from '../lib/store.svelte.js';

	const counts = $derived.by(() => {
		const c = { live: 0, expiring: 0, expired: 0 };
		for (const k of app.keys) c[keyStatus(k)]++;
		return c;
	});

	const expiringSoon = $derived(
		app.keys
			.filter((k) => keyStatus(k) === 'expiring')
			.sort((a, b) => Date.parse(a.expires) - Date.parse(b.expires))
			.slice(0, 6),
	);

	const recent = $derived(
		[...app.keys].sort((a, b) => Date.parse(b.created || 0) - Date.parse(a.created || 0)).slice(0, 5),
	);

	// Only the next setup step, not the whole manual.
	const nextStep = $derived(
		app.origins.length === 0 ? 'origin' : app.keys.length === 0 ? 'link' : null,
	);
</script>

<div class="page">
	{#if nextStep}
		<section class="panel setup" aria-labelledby="setup-h">
			<div>
				<h2 id="setup-h">
					{nextStep === 'origin' ? 'Add the service you want to share' : 'Make your first link'}
				</h2>
				<p class="muted">
					{nextStep === 'origin'
						? 'An origin is a tunnel hostname plus the Access service token that lets Wicketgate in. Discover can fill in the hostname for you.'
						: 'Pick who the link is for and when it should stop working. You can revoke it any time.'}
				</p>
			</div>
			<div class="setup-actions">
				{#if nextStep === 'origin'}
					<button class="btn primary" type="button" onclick={() => (app.originForm = { open: true, editing: null, prefill: null })}>
						<Icon name="plus" /> Add origin
					</button>
					<a class="btn" href="#/discover"><Icon name="discover" /> Discover hostnames</a>
				{:else}
					<button class="btn primary" type="button" onclick={() => (app.newLink = { open: true })}>
						<Icon name="ticket" /> New link
					</button>
				{/if}
			</div>
		</section>
	{/if}

	<dl class="tally panel">
		<div>
			<dt>Live links</dt>
			<dd class="num">{app.loaded ? counts.live + counts.expiring : '–'}</dd>
		</div>
		<div class={{ warn: counts.expiring > 0 }}>
			<dt>Expiring in 7 days</dt>
			<dd class="num">{app.loaded ? counts.expiring : '–'}</dd>
		</div>
		<div>
			<dt>Expired</dt>
			<dd class="num">{app.loaded ? counts.expired : '–'}</dd>
		</div>
		<div>
			<dt>Origins</dt>
			<dd class="num">{app.loaded ? app.origins.length : '–'}</dd>
		</div>
	</dl>

	<AccessCard />

	{#if expiringSoon.length > 0}
		<section aria-labelledby="exp-h">
			<div class="section-head">
				<h2 id="exp-h">Expiring soon</h2>
				<a class="more" href="#/keys?status=expiring">All expiring <Icon name="arrow" size={16} /></a>
			</div>
			<div class="strip">
				{#each expiringSoon as k (k.key)}
					<Ticket {k}>
						{#snippet actions()}
							<button class="btn small" type="button" onclick={() => copyLink(k.key)}><Icon name="copy" size={16} /> Copy</button>
						{/snippet}
					</Ticket>
				{/each}
			</div>
		</section>
	{/if}

	{#if recent.length > 0}
		<section aria-labelledby="recent-h">
			<div class="section-head">
				<h2 id="recent-h">Recently made</h2>
				<a class="more" href="#/keys">All links <Icon name="arrow" size={16} /></a>
			</div>
			<ul class="recent panel">
				{#each recent as k (k.key)}
					{@const s = keyStatus(k)}
					<li>
						<div class="who">
							<span class="name">{k.name || 'unnamed'}</span>
							<span class="muted">{originLabel(k.origin)}</span>
						</div>
						<time class="muted when" datetime={k.created} title={fullDate(k.created)}>{relative(k.created)}</time>
						<span class="badge {s}">{s === 'expired' ? 'Expired' : s === 'expiring' ? 'Expiring' : 'Live'}</span>
						<button class="btn quiet small icon" type="button" aria-label="Copy link for {k.name || 'unnamed'}" onclick={() => copyLink(k.key)}>
							<Icon name="copy" size={16} />
						</button>
					</li>
				{/each}
			</ul>
		</section>
	{/if}
</div>

<style>
	.page { display: grid; gap: 2rem; }

	.setup {
		display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 1rem 2rem;
		padding: 1.25rem; background: var(--stock); color: var(--stock-ink); border-color: transparent;
	}
	.setup p { margin-top: 0.3rem; max-width: 60ch; color: var(--stock-muted); }
	.setup-actions { display: flex; flex-wrap: wrap; gap: 0.5rem; }

	.tally { display: grid; grid-template-columns: repeat(4, 1fr); margin: 0; overflow: hidden; }
	.tally div { padding: 1rem 1.25rem; }
	.tally div + div { border-inline-start: 1px solid var(--line); }
	.tally dt { font-size: 0.8125rem; color: var(--muted); }
	.tally dd { margin: 0.15rem 0 0; font-size: 1.75rem; font-weight: 650; letter-spacing: -0.02em; }
	.tally .warn dd { color: var(--warn); }

	.section-head { display: flex; align-items: baseline; justify-content: space-between; gap: 1rem; margin-bottom: 0.75rem; }
	.more { display: inline-flex; align-items: center; gap: 0.25rem; font-size: 0.875rem; font-weight: 560; color: var(--muted); text-decoration: none; }
	.more:hover { color: var(--ink); }

	.strip { display: grid; grid-template-columns: repeat(auto-fill, minmax(19rem, 1fr)); gap: 0.75rem; }

	.recent { list-style: none; margin: 0; padding: 0; }
	.recent li {
		display: grid; grid-template-columns: minmax(0, 1fr) auto auto auto; align-items: center; gap: 1rem;
		padding: 0.6rem 0.6rem 0.6rem 1rem;
	}
	.recent li + li { border-top: 1px solid var(--line); }
	.who { display: flex; flex-wrap: wrap; column-gap: 0.6rem; min-width: 0; }
	.name { font-weight: 600; overflow-wrap: anywhere; }
	.when { font-size: 0.875rem; }

	@media (max-width: 40rem) {
		.page { gap: 1.5rem; }
		.tally { grid-template-columns: 1fr 1fr; }
		.tally div:nth-child(3) { border-inline-start: 0; }
		.tally div:nth-child(n + 3) { border-top: 1px solid var(--line); }
		.tally dd { font-size: 1.5rem; }
		.recent li { grid-template-columns: minmax(0, 1fr) auto auto; gap: 0.6rem; }
		.when { display: none; }
		.who { flex-direction: column; }
	}
</style>
