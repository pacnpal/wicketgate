<script>
	import Icon from './Icon.svelte';
	import { app, api, toast, refresh } from './store.svelte.js';

	// Add or edit an origin. The slug is what keys point at, so it can't change once saved.
	// Blank token fields on an edit keep the current token: PATCH ignores empty values.
	const editing = app.originForm.editing;
	const start = editing ?? app.originForm.prefill ?? {};

	let hostname = $state(start.hostname ?? '');
	// Suggest a slug from the hostname until the person types their own.
	let typedSlug = $state(start.slug ?? null);
	const slug = $derived(
		typedSlug ??
			hostname.split('.')[0].toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/^-+|-+$/g, '').slice(0, 48),
	);
	let label = $state(start.label ?? '');
	let tokenId = $state('');
	let tokenSecret = $state('');
	let busy = $state(false);
	let error = $state('');

	async function submit(e) {
		e.preventDefault();
		error = '';
		if (editing && !tokenId.trim() !== !tokenSecret.trim()) {
			error = 'Enter both the service token ID and secret, or leave both blank to keep the current token.';
			return;
		}
		const body = {
			hostname: hostname.trim(),
			label: label.trim() || slug,
			serviceTokenId: tokenId.trim(),
			serviceTokenSecret: tokenSecret.trim(),
		};
		busy = true;
		try {
			if (editing) await api('PATCH', '/admin/origins/' + encodeURIComponent(editing.slug), body);
			else await api('POST', '/admin/origins', { slug: slug.trim(), ...body });
			toast(editing ? `Saved “${body.label}”` : `Added “${body.label}”`);
			app.originForm.open = false;
			await refresh();
		} catch (err) {
			error = err.message;
		} finally {
			busy = false;
		}
	}
</script>

<form class="form" onsubmit={submit}>
	<label class="field">
		<span>Hostname</span>
		<!-- svelte-ignore a11y_autofocus -->
		<input
			type="text"
			bind:value={hostname}
			required
			maxlength="253"
			placeholder="jellyfin.example.com"
			autocomplete="off"
			autocapitalize="off"
			spellcheck="false"
			inputmode="url"
			autofocus={!app.originForm.prefill}
		/>
		<span class="hint">The public hostname of the tunnel route, behind Cloudflare Access.</span>
	</label>

	<div class="pair">
		<label class="field">
			<span>Name</span>
			<input type="text" bind:value={label} maxlength="100" placeholder="Jellyfin" autocomplete="off" />
		</label>
		<label class="field">
			<span>Slug</span>
			<input
				type="text"
				value={slug}
				oninput={(e) => (typedSlug = e.currentTarget.value)}
				disabled={!!editing}
				required
				maxlength="48"
				pattern="[a-z0-9]([a-z0-9-]*[a-z0-9])?"
				autocomplete="off"
				autocapitalize="off"
				spellcheck="false"
				class="mono"
			/>
		</label>
	</div>
	<p class="hint slug-hint">
		{editing
			? "The slug can't change, because links point at it."
			: 'Lowercase letters, digits and dashes. Links point at it, so it stays fixed.'}
	</p>

	<fieldset class="token">
		<legend>Access service token</legend>
		<label class="field">
			<span>Client ID</span>
			<!-- svelte-ignore a11y_autofocus -->
			<input
				type="text"
				bind:value={tokenId}
				required={!editing}
				placeholder={editing ? 'Leave blank to keep the current one' : 'CF-Access-Client-Id'}
				autocomplete="off"
				spellcheck="false"
				class="mono"
				autofocus={!!app.originForm.prefill}
			/>
		</label>
		<label class="field">
			<span>Client secret</span>
			<input
				type="password"
				bind:value={tokenSecret}
				required={!editing}
				placeholder={editing ? 'Leave blank to keep the current one' : 'CF-Access-Client-Secret'}
				autocomplete="off"
				class="mono"
			/>
		</label>
		<p class="hint">Saved values are never shown again. Make the token in Zero Trust under Access, Service credentials.</p>
	</fieldset>

	{#if error}
		<p class="notice error" role="alert"><Icon name="alert" size={16} />{error}</p>
	{/if}

	<div class="row">
		<button class="btn primary" type="submit" disabled={busy}>
			{busy ? 'Saving…' : editing ? 'Save changes' : 'Add origin'}
		</button>
		<button class="btn quiet" type="button" onclick={() => (app.originForm.open = false)}>Cancel</button>
	</div>
</form>

<style>
	.form { display: grid; gap: 1.1rem; }
	.pair { display: grid; grid-template-columns: 1fr 1fr; gap: 0.75rem; }
	.slug-hint { margin-top: -0.7rem; }
	.token {
		display: grid; gap: 0.75rem; margin: 0; padding: 0.9rem;
		border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel);
		min-width: 0;
	}
	legend { padding: 0 0.3rem; font-size: 0.875rem; font-weight: 620; }
	.row { display: flex; gap: 0.5rem; }
	.row .btn.primary { flex: 1 1 auto; }
	@media (max-width: 30rem) {
		.pair { grid-template-columns: 1fr; }
	}
</style>
