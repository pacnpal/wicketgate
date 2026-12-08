<script>
	import Icon from './Icon.svelte';

	// A native modal <dialog>: focus trap, Escape and the top layer come from the browser.
	// It's a centred panel on wide screens and a bottom sheet on phones.
	let { open = $bindable(false), title, size = 'md', onclose, children } = $props();

	let el;
	const titleId = `dlg-${Math.random().toString(36).slice(2, 8)}`;

	$effect(() => {
		if (open && !el.open) el.showModal();
		else if (!open && el.open) el.close();
	});
</script>

<!-- Clicks on the backdrop land on the <dialog> itself, since the content fills it. -->
<dialog
	bind:this={el}
	class="dialog {size}"
	aria-labelledby={titleId}
	onclose={() => {
		open = false;
		onclose?.();
	}}
	onclick={(e) => e.target === el && el.close()}
>
	<div class="inner">
		<header>
			<h2 id={titleId}>{title}</h2>
			<button class="btn quiet small icon" type="button" aria-label="Close" onclick={() => el.close()}>
				<Icon name="close" />
			</button>
		</header>
		{#if open}
			{@render children()}
		{/if}
	</div>
</dialog>

<style>
	.dialog {
		width: min(100% - 2rem, 32rem);
		max-height: min(100dvh - 2rem, 48rem);
		padding: 0;
		border: 1px solid var(--line);
		border-radius: 0.875rem;
		background: var(--surface);
		color: var(--ink);
		box-shadow: var(--shadow-lift);
		overflow: auto;
		overscroll-behavior: contain;
	}
	.dialog.sm { width: min(100% - 2rem, 26rem); }
	.dialog::backdrop { background: oklch(0.2 0.03 170 / 0.45); }
	.dialog[open] { animation: rise 200ms cubic-bezier(0.16, 1, 0.3, 1); }
	.inner { display: grid; gap: 1.25rem; padding: 1.25rem 1.25rem 1.5rem; }
	header { display: flex; align-items: center; justify-content: space-between; gap: 1rem; margin: -0.25rem -0.4rem 0 0; }

	@keyframes rise {
		from { opacity: 0; transform: translateY(0.75rem); }
	}

	@media (max-width: 40rem) {
		.dialog, .dialog.sm {
			width: 100%;
			max-width: none;
			margin: auto 0 0;
			border-radius: 1rem 1rem 0 0;
			border-bottom: 0;
			max-height: 92dvh;
		}
		.inner { padding-bottom: calc(1.5rem + env(safe-area-inset-bottom)); }
	}
</style>
