<script>
	import Icon from './lib/Icon.svelte';
	import Dialog from './lib/Dialog.svelte';
	import NewLink from './lib/NewLink.svelte';
	import OriginForm from './lib/OriginForm.svelte';
	import Login from './pages/Login.svelte';
	import Overview from './pages/Overview.svelte';
	import Keys from './pages/Keys.svelte';
	import Origins from './pages/Origins.svelte';
	import Discover from './pages/Discover.svelte';
	import { app, clock, start, signOut, refresh, toggleTheme, effectiveTheme } from './lib/store.svelte.js';

	// Hash routes, so they never collide with the admin API under /admin/*.
	const PAGES = {
		'': { title: 'Overview', icon: 'overview', component: Overview },
		keys: { title: 'Links', icon: 'ticket', component: Keys },
		origins: { title: 'Origins', icon: 'origin', component: Origins },
		discover: { title: 'Discover', icon: 'discover', component: Discover },
	};

	function parseHash() {
		const [path, query] = location.hash.replace(/^#\/?/, '').split('?');
		return { name: PAGES[path] ? path : '', params: new URLSearchParams(query), raw: location.hash };
	}

	let route = $state(parseHash());
	const page = $derived(PAGES[route.name]);
	let mainEl = $state();

	function onHashChange() {
		route = parseHash();
		mainEl?.focus({ preventScroll: true });
		scrollTo(0, 0);
	}

	$effect(() => {
		document.title = `${page.title} · Wicketgate`;
	});

	start();

	// Relative times and statuses read clock.now, so this moves them along.
	$effect(() => {
		const t = setInterval(() => (clock.now = Date.now()), 60_000);
		return () => clearInterval(t);
	});

	const dark = $derived(effectiveTheme() === 'dark');

	const RAIL_KEY = 'wicketgate.rail';
	let collapsed = $state(localStorage.getItem(RAIL_KEY) === 'collapsed');
	function toggleRail() {
		collapsed = !collapsed;
		localStorage.setItem(RAIL_KEY, collapsed ? 'collapsed' : 'open');
	}

	function closeConfirm(result) {
		app.confirm?.resolve(result);
		app.confirm = null;
	}
</script>

<svelte:window onhashchange={onHashChange} />

{#snippet nav(cls)}
	<ul class={cls}>
		{#each Object.entries(PAGES) as [name, p] (name)}
			<li>
				<a href="#/{name}" aria-current={route.name === name ? 'page' : undefined} title={collapsed && cls === 'links' ? p.title : undefined}>
					<Icon name={p.icon} size={20} />
					<span>{p.title}</span>
				</a>
			</li>
		{/each}
	</ul>
{/snippet}

{#snippet utilities()}
	<button class="util" type="button" onclick={toggleTheme} aria-label={dark ? 'Use light theme' : 'Use dark theme'}>
		<Icon name={dark ? 'sun' : 'moon'} />
		<span class="util-label">{dark ? 'Light theme' : 'Dark theme'}</span>
	</button>
	{#if app.authRequired}
		<button class="util" type="button" onclick={signOut} aria-label="Sign out">
			<Icon name="signout" />
			<span class="util-label">Sign out</span>
		</button>
	{/if}
{/snippet}

{#if app.authRequired === null}
	<div class="boot" aria-busy="true"></div>
{:else if !app.signedIn}
	<Login />
{:else}
	<div class="shell" class:collapsed>
		<nav class="rail" aria-label="Main">
			<a class="brand" href="#/" title={collapsed ? 'Wicketgate' : undefined}><Icon name="ticket" size={22} /> <span class="brand-name">Wicketgate</span></a>
			{@render nav('links')}
			<div class="rail-foot">
				<button class="util" type="button" onclick={toggleRail} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} title={collapsed ? 'Expand sidebar' : undefined}>
					<Icon name="sidebar" />
					<span class="util-label">Collapse</span>
				</button>
				{@render utilities()}
			</div>
		</nav>

		<header class="topbar">
			<a class="brand" href="#/"><Icon name="ticket" size={22} /> Wicketgate</a>
			<div class="topbar-utils">{@render utilities()}</div>
		</header>

		<main bind:this={mainEl} tabindex="-1">
			<div class="pagehead">
				<h1>{page.title}</h1>
				<div class="pagehead-actions">
					{#if route.name === 'origins'}
						<button class="btn" type="button" onclick={() => (app.originForm = { open: true, editing: null, prefill: null })}>
							<Icon name="plus" /> Add origin
						</button>
					{/if}
					<button class="btn primary" type="button" onclick={() => (app.newLink = { open: true })}>
						<Icon name="plus" /> New link
					</button>
				</div>
			</div>

			{#if app.loadError}
				<div class="notice error load-error" role="alert">
					<Icon name="alert" size={16} />
					<div>
						<p>Couldn't load your links and origins. {app.loadError}</p>
						<button class="btn small" type="button" onclick={refresh}>Try again</button>
					</div>
				</div>
			{/if}

			{#key route.raw}
				<page.component params={route.params} />
			{/key}
		</main>

		<nav class="tabbar" aria-label="Main">{@render nav('tabs')}</nav>
	</div>

	<Dialog bind:open={app.newLink.open} title="New link">
		<NewLink />
	</Dialog>

	<Dialog bind:open={app.originForm.open} title={app.originForm.editing ? `Edit ${app.originForm.editing.label || app.originForm.editing.slug}` : 'Add origin'}>
		<OriginForm />
	</Dialog>

	<Dialog open={!!app.confirm} size="sm" title={app.confirm?.title ?? ''} onclose={() => closeConfirm(false)}>
		<div class="confirm">
			<p>{app.confirm.body}</p>
			<div class="confirm-actions">
				<button class="btn quiet" type="button" onclick={() => closeConfirm(false)}>Cancel</button>
				<button class={['btn', app.confirm.tone ?? 'danger']} type="button" onclick={() => closeConfirm(true)}>{app.confirm.action}</button>
			</div>
		</div>
	</Dialog>
{/if}

<div class="toasts" aria-live="polite">
	{#each app.toasts as t (t.id)}
		<p class="toast {t.tone}" role={t.tone === 'error' ? 'alert' : 'status'}>
			<Icon name={t.tone === 'error' ? 'alert' : 'check'} size={16} />{t.message}
		</p>
	{/each}
</div>

<style>
	.boot { min-height: 100dvh; background: var(--ground); }

	.shell {
		display: grid;
		grid-template-columns: var(--rail-w) minmax(0, 1fr);
		min-height: 100dvh;
	}

	.rail {
		position: sticky; top: 0; height: 100dvh;
		display: flex; flex-direction: column; gap: 1.5rem;
		padding: 1.1rem 0.75rem;
		background: var(--rail); color: var(--rail-ink);
	}
	.brand {
		display: flex; align-items: center; gap: 0.55rem;
		padding: 0.35rem 0.6rem; font-size: 1.0625rem; font-weight: 680; letter-spacing: -0.01em;
		color: inherit; text-decoration: none;
	}
	.rail .brand :global(svg) { color: var(--rail-accent); }
	.links { list-style: none; margin: 0; padding: 0; display: grid; gap: 0.15rem; }
	.links a, .util {
		display: flex; align-items: center; gap: 0.7rem; width: 100%;
		min-height: 2.5rem; padding: 0 0.7rem; border: 0; border-radius: var(--radius);
		background: none; color: var(--rail-muted); font: inherit; font-weight: 560; text-decoration: none; cursor: pointer;
		transition: background-color 150ms ease-out, color 150ms ease-out;
	}
	.links a:hover, .util:hover { background: var(--rail-hover); color: var(--rail-ink); }
	.links a[aria-current='page'] { background: var(--rail-current); color: var(--rail-ink); }
	.links a[aria-current='page'] :global(svg) { color: var(--rail-accent); }
	.rail-foot { margin-top: auto; display: grid; gap: 0.15rem; }
	.rail :focus-visible { outline-color: var(--rail-accent); }

	.shell.collapsed { grid-template-columns: 4.25rem minmax(0, 1fr); }
	.collapsed .rail { padding-inline: 0.5rem; }
	.collapsed .rail :is(.brand, .links a, .util) { justify-content: center; padding-inline: 0; }
	.collapsed .rail :is(.brand-name, .links span, .util-label) {
		position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%);
	}

	.topbar { display: none; }
	.tabbar { display: none; }

	main { padding: 1.75rem clamp(1.25rem, 3vw, 2.75rem) 3rem; outline: none; max-width: 78rem; width: 100%; }
	.pagehead { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 1rem; margin-bottom: 1.5rem; }
	.pagehead-actions { display: flex; gap: 0.5rem; }
	.load-error { margin-bottom: 1.5rem; }
	.load-error .btn { margin-top: 0.5rem; }

	.confirm { display: grid; gap: 1.25rem; }
	.confirm p { color: var(--muted); }
	.confirm-actions { display: flex; justify-content: end; gap: 0.5rem; }

	.toasts {
		position: fixed; z-index: 10; left: 50%; bottom: 1.25rem; translate: -50% 0;
		display: grid; gap: 0.5rem; justify-items: center; width: max-content; max-width: calc(100% - 2rem);
		pointer-events: none;
	}
	.toast {
		display: flex; align-items: center; gap: 0.5rem;
		padding: 0.6rem 0.95rem; border-radius: var(--radius);
		background: var(--ink); color: var(--ground); box-shadow: var(--shadow-lift);
		font-size: 0.875rem; font-weight: 560;
		animation: toast-in 200ms cubic-bezier(0.16, 1, 0.3, 1);
	}
	.toast.ok :global(svg) { color: var(--stock); }
	.toast.error { background: var(--danger); color: oklch(0.99 0 0); }
	@keyframes toast-in { from { opacity: 0; transform: translateY(0.5rem); } }

	@media (max-width: 48rem) {
		.shell { display: block; padding-bottom: calc(4rem + env(safe-area-inset-bottom)); }
		.rail { display: none; }
		.topbar {
			position: sticky; top: 0; z-index: 5;
			display: flex; align-items: center; justify-content: space-between;
			padding: 0.4rem 0.5rem 0.4rem 0.6rem; background: var(--rail); color: var(--rail-ink);
		}
		.topbar .brand :global(svg) { color: var(--rail-accent); }
		.topbar-utils { display: flex; }
		.topbar .util { width: 2.75rem; height: 2.75rem; padding: 0; justify-content: center; }
		.util-label { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
		.topbar :focus-visible { outline-color: var(--rail-accent); }

		main { padding: 1.25rem 1rem 2rem; }
		.pagehead { margin-bottom: 1.25rem; }

		.tabbar {
			position: fixed; z-index: 5; inset: auto 0 0;
			display: block; padding-bottom: env(safe-area-inset-bottom);
			background: var(--surface); border-top: 1px solid var(--line);
		}
		.tabs { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(4, 1fr); }
		.tabs a {
			display: grid; justify-items: center; gap: 0.15rem; padding: 0.55rem 0 0.5rem;
			font-size: 0.75rem; font-weight: 600; color: var(--muted); text-decoration: none;
		}
		.tabs a[aria-current='page'] { color: var(--action); }
		.toasts { bottom: calc(4.75rem + env(safe-area-inset-bottom)); }
	}
</style>
