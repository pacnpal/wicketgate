<script>
	import { app, keyStatus, originLabel, shareUrl, shortDate, fullDate, relative } from './store.svelte.js';

	// A share link drawn as an admission ticket: the body says who it's for and where it goes,
	// the stub carries the expiry and the serial. Revoking tears the stub off.
	let { k, size = 'compact', actions } = $props();

	const status = $derived(keyStatus(k));
	const voiding = $derived(app.voiding.includes(k.key));
	const serial = $derived(k.key.slice(0, 8));
</script>

<article class={['ticket', size, status, { voiding }]}>
	<div class="body">
		<h3 class="name">{k.name || 'unnamed'}</h3>
		<p class="venue">{originLabel(k.origin)}</p>
		{#if size === 'issued'}
			<p class="link"><span class="sr-only">Link: </span>{shareUrl(k.key)}</p>
		{/if}
		{#if actions}
			<div class="actions">{@render actions()}</div>
		{/if}
	</div>
	<div class="stub">
		{#if status === 'expired'}
			<span class="stub-label">Expired</span>
			<time class="stub-date" datetime={k.expires} title={fullDate(k.expires)}>{shortDate(k.expires)}</time>
		{:else if k.expires}
			<span class="stub-label">Valid until</span>
			<time class="stub-date" datetime={k.expires} title={fullDate(k.expires)}>{shortDate(k.expires)}</time>
			<span class="stub-rel">{relative(k.expires)}</span>
		{:else}
			<span class="stub-label">Valid</span>
			<span class="stub-date">No expiry</span>
		{/if}
		<span class="serial">No. {serial}</span>
	</div>
</article>

<style>
	.ticket {
		--stub-w: 7.5rem;
		--notch: 0.55rem;
		--perf-x: calc(100% - var(--stub-w));
		--paper: var(--stock);
		position: relative;
		display: grid;
		grid-template-columns: minmax(0, 1fr) var(--stub-w);
		min-height: 6rem;
		border-radius: 0.5rem;
		color: var(--stock-ink);
		/* Two notches punched where the perforation meets each edge. */
		mask:
			radial-gradient(circle var(--notch) at var(--perf-x) 0, #0000 97%, #000),
			radial-gradient(circle var(--notch) at var(--perf-x) 100%, #0000 97%, #000);
		mask-composite: intersect;
		transition: color 200ms ease-out;
	}
	.ticket.expiring { --perf: var(--warn); }
	.ticket.expired { --paper: var(--void-stock); color: var(--void-ink); --perf: var(--void-ink); }

	.body, .stub { background-color: var(--paper); transition: background-color 200ms ease-out; }
	.body { display: grid; align-content: start; gap: 0.15rem; padding: 0.85rem 1rem 0.9rem; min-width: 0; }
	.name { font-size: 1rem; font-weight: 650; overflow-wrap: anywhere; }
	.venue { font-size: 0.875rem; opacity: 0.85; }
	.link {
		margin-top: 0.75rem; padding: 0.6rem 0.7rem;
		border-radius: 0.375rem; background: var(--surface); color: var(--ink);
		font-family: var(--mono); font-size: 0.8125rem; line-height: 1.45;
		overflow-wrap: anywhere; user-select: all;
	}
	.actions { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.75rem; }

	.stub {
		display: grid; white-space: nowrap; align-content: center; justify-items: start; gap: 0.05rem;
		padding: 0.85rem 0.9rem 0.85rem 1.1rem;
		/* The perforation belongs to the stub, so it leaves with it. */
		background-image: repeating-linear-gradient(to bottom, var(--perf) 0 0.3rem, transparent 0.3rem 0.6rem);
		background-size: 2px calc(100% - 2 * var(--notch) - 0.4rem);
		background-position: 0 center;
		background-repeat: no-repeat;
		transform-origin: 0 100%;
		transition: background-color 200ms ease-out, transform 200ms cubic-bezier(0.5, 0, 0.75, 0), opacity 200ms ease-in;
	}
	.stub-label { font-size: 0.6875rem; font-weight: 650; letter-spacing: 0.04em; text-transform: uppercase; opacity: 0.8; }
	.stub-date { font-size: 1rem; font-weight: 650; font-variant-numeric: tabular-nums; }
	.stub-rel { font-size: 0.8125rem; opacity: 0.85; }
	.expiring .stub-rel { color: var(--warn); opacity: 1; font-weight: 600; }
	.serial { margin-top: 0.4rem; font-family: var(--mono); font-size: 0.75rem; opacity: 0.75; }

	.issued { --stub-w: 8.5rem; min-height: 9rem; }
	.issued .body { padding: 1.1rem 1.2rem 1.2rem; }
	.issued .name { font-size: 1.25rem; }

	/* The tear: the stub drops away from the perforation, then the ticket leaves the list. */
	.voiding .stub { transform: translate(0.4rem, 0.9rem) rotate(9deg); opacity: 0; }
	.voiding { --paper: var(--void-stock); color: var(--void-ink); }

	@media (max-width: 30rem) {
		.issued { --stub-w: 7.5rem; }
		.issued .name { font-size: 1.125rem; }
	}
</style>
