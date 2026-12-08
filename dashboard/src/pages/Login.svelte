<script>
	import Icon from '../lib/Icon.svelte';
	import { signIn } from '../lib/store.svelte.js';

	let secret = $state('');
	let busy = $state(false);
	let error = $state('');
	// Only a rejected secret marks the field. A setup error isn't the field's fault.
	let wrongSecret = $state(false);

	async function submit(e) {
		e.preventDefault();
		if (!secret.trim()) return;
		busy = true;
		({ error, wrongSecret } = await signIn(secret.trim()));
		busy = false;
	}
</script>

<main class="login">
	<form class="panel" onsubmit={submit}>
		<div class="brand"><Icon name="ticket" size={22} /> Wicketgate</div>
		<h1>Sign in</h1>
		<label class="field">
			<span>Admin secret</span>
			<!-- svelte-ignore a11y_autofocus -->
			<input
				type="password"
				bind:value={secret}
				autocomplete="current-password"
				aria-invalid={wrongSecret ? 'true' : undefined}
				aria-describedby="login-hint"
				autofocus
			/>
			<span class="hint" id="login-hint">The <code>ADMIN_SECRET</code> Worker secret. Reloading the page signs you out.</span>
		</label>
		{#if error}
			<p class="notice error" role="alert"><Icon name="alert" size={16} />{error}</p>
		{/if}
		<button class="btn primary" type="submit" disabled={busy || !secret.trim()}>{busy ? 'Signing in…' : 'Sign in'}</button>
	</form>
</main>

<style>
	.login { display: grid; place-items: center; min-height: 100dvh; padding: 1.5rem; background: var(--rail); }
	form { display: grid; gap: 1.1rem; width: min(100%, 24rem); padding: 1.75rem; box-shadow: var(--shadow-lift); }
	.brand { display: flex; align-items: center; gap: 0.5rem; font-weight: 650; color: var(--action); }
	h1 { margin-top: 0.25rem; }
</style>
