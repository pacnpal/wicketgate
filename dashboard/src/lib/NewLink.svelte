<script>
	import Icon from './Icon.svelte';
	import Ticket from './Ticket.svelte';
	import { app, api, toast, copyLink, shareUrl, DAY } from './store.svelte.js';

	// The form inside the "New link" dialog. After the link is made, the dialog shows it as a ticket.
	const PRESETS = [
		{ value: 'never', label: 'Never' },
		{ value: '1', label: '1 day' },
		{ value: '7', label: '7 days' },
		{ value: '30', label: '30 days' },
		{ value: 'date', label: 'Date' },
	];

	let name = $state('');
	let origin = $state(app.newLink.origin || app.origins[0]?.slug || '');
	let expiry = $state('never');
	let date = $state('');
	let busy = $state(false);
	let error = $state('');
	let issued = $state(null);

	const today = new Date();
	const minDate = `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, '0')}-${String(today.getDate()).padStart(2, '0')}`;
	const canShare = typeof navigator.share === 'function';

	function expiresIso() {
		if (expiry === 'never') return undefined;
		// A picked date means the link works through the end of that day, in this browser's time zone.
		if (expiry === 'date') return date ? new Date(date + 'T23:59:59').toISOString() : null;
		return new Date(Date.now() + Number(expiry) * DAY).toISOString();
	}

	async function submit(e) {
		e.preventDefault();
		error = '';
		const expires = expiresIso();
		if (expires === null) {
			error = 'Pick the last day the link should work.';
			return;
		}
		busy = true;
		try {
			const { data } = await api('POST', '/admin/keys', { name: name.trim() || 'unnamed', origin, expires });
			issued = { ...data, created: new Date().toISOString() };
			app.keys = [issued, ...app.keys];
		} catch (err) {
			error = err.message;
		} finally {
			busy = false;
		}
	}

	async function share() {
		try {
			await navigator.share({ title: 'Wicketgate link', url: shareUrl(issued.key) });
		} catch (err) {
			if (err.name !== 'AbortError') toast("Couldn't open the share sheet.", 'error');
		}
	}

	function another() {
		issued = null;
		name = '';
	}
</script>

{#if issued}
	<div class="done">
		<Ticket k={issued} size="issued">
			{#snippet actions()}
				<button class="btn primary" type="button" onclick={() => copyLink(issued.key)}>
					<Icon name="copy" /> Copy link
				</button>
				{#if canShare}
					<button class="btn" type="button" onclick={share}><Icon name="share" /> Share</button>
				{/if}
			{/snippet}
		</Ticket>
		<p class="hint">
			Anyone with this link can use {app.origins.find((o) => o.slug === issued.origin)?.label || issued.origin}.
			It stays in your key list, so you can copy it again or revoke it later.
		</p>
		<div class="row">
			<button class="btn" type="button" onclick={another}><Icon name="plus" /> Make another</button>
			<button class="btn quiet" type="button" onclick={() => (app.newLink.open = false)}>Done</button>
		</div>
	</div>
{:else if app.origins.length === 0}
	<div class="done">
		<p>A link needs an origin to point at. Add the service first, then come back here.</p>
		<div class="row">
			<button
				class="btn primary"
				type="button"
				onclick={() => {
					app.newLink.open = false;
					app.originForm = { open: true, editing: null, prefill: null };
				}}><Icon name="plus" /> Add an origin</button
			>
		</div>
	</div>
{:else}
	<form class="form" onsubmit={submit}>
		<label class="field">
			<span>Who is it for?</span>
			<!-- svelte-ignore a11y_autofocus -->
			<input type="text" bind:value={name} maxlength="100" placeholder="Dad's phone" autocomplete="off" autofocus />
			<span class="hint">Only you see this name. It helps you find the link later.</span>
		</label>

		<label class="field">
			<span>Service</span>
			<select bind:value={origin} required>
				{#each app.origins as o (o.slug)}
					<option value={o.slug}>{o.label || o.slug} · {o.hostname}</option>
				{/each}
			</select>
		</label>

		<fieldset class="field">
			<legend>Expires</legend>
			<div class="segmented">
				{#each PRESETS as p (p.value)}
					<label><input type="radio" name="expiry" value={p.value} bind:group={expiry} />{p.label}</label>
				{/each}
			</div>
			{#if expiry === 'date'}
				<input type="date" bind:value={date} min={minDate} aria-label="Last day the link works" required />
				<span class="hint">The link works until the end of that day.</span>
			{/if}
		</fieldset>

		{#if error}
			<p class="notice error" role="alert"><Icon name="alert" size={16} />{error}</p>
		{/if}

		<div class="row">
			<button class="btn primary" type="submit" disabled={busy}>
				<Icon name="ticket" />
				{busy ? 'Making link…' : 'Make link'}
			</button>
		</div>
	</form>
{/if}

<style>
	.form, .done { display: grid; gap: 1.1rem; }
	fieldset { border: 0; margin: 0; padding: 0; min-width: 0; }
	legend { padding: 0; margin-bottom: 0.35rem; font-size: 0.875rem; font-weight: 560; }
	.segmented { display: flex; }
	.segmented label { flex: 1 1 auto; justify-content: center; padding: 0 0.6rem; }
	.row { display: flex; flex-wrap: wrap; gap: 0.5rem; }
	.row .btn.primary { flex: 1 1 auto; }
</style>
