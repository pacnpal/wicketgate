// Shared state and the admin API client.

// Memory only. /s/ pages are proxied on this same origin, so anything in web storage would be
// readable by whatever service a share link opens. A reload means signing in again.
let adminSecret = '';
const THEME_KEY = 'wicketgate.theme';
export const DAY = 86_400_000;
export const EXPIRING_WINDOW = 7 * DAY;

export const app = $state({
	authRequired: null, // null until /admin/auth-mode answers
	signedIn: false,
	loaded: false,
	loadError: '',
	origins: [],
	originsMore: false,
	keys: [],
	keysMore: false,
	toasts: [],
	// Dialogs any page can open.
	newLink: { open: false },
	originForm: { open: false, editing: null, prefill: null },
	confirm: null,
	// Revoked keys stay in the list for a moment so the stub can tear off.
	voiding: [],
});

// Relative times and statuses read this, so they update when App ticks it each minute.
export const clock = $state({ now: Date.now() });

export class ApiError extends Error {
	constructor(status, message) {
		super(message);
		this.status = status;
	}
}

export async function api(method, path, body) {
	const headers = {};
	if (body) headers['Content-Type'] = 'application/json';
	const secret = adminSecret;
	if (secret) headers.Authorization = 'Bearer ' + secret;
	let res;
	try {
		res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
	} catch {
		throw new ApiError(0, "Can't reach the Worker. Check your connection and try again.");
	}
	const data = await res.json().catch(() => ({}));
	// Only a 401 for the current secret ends the session, not a late one sent with an old secret.
	if (res.status === 401 && app.signedIn && app.authRequired && secret === adminSecret) {
		signOut();
		toast('Your session ended. Sign in again.', 'error');
	}
	if (!res.ok) throw new ApiError(res.status, data.error || `The Worker answered ${res.status}.`);
	return { status: res.status, data };
}

export async function start() {
	try {
		const res = await fetch('/admin/auth-mode');
		app.authRequired = (await res.json()).authRequired !== false;
	} catch {
		app.authRequired = true;
	}
	if (!app.authRequired) {
		app.signedIn = true;
		await refresh();
	}
}

// Returns { error, wrongSecret }. error is '' when the secret works.
export async function signIn(secret) {
	adminSecret = secret;
	try {
		await api('GET', '/admin/origins');
	} catch (e) {
		adminSecret = '';
		if (e.status === 401) return { error: "That secret doesn't match ADMIN_SECRET.", wrongSecret: true };
		return { error: e.message, wrongSecret: false };
	}
	app.signedIn = true;
	await refresh();
	return { error: '', wrongSecret: false };
}

export function signOut() {
	adminSecret = '';
	app.signedIn = false;
	app.loaded = false;
	app.origins = [];
	app.keys = [];
}

export async function refresh() {
	app.loadError = '';
	try {
		const [o, k] = await Promise.all([api('GET', '/admin/origins'), api('GET', '/admin/keys')]);
		app.origins = o.data.origins ?? [];
		app.originsMore = !!o.data.hasMore;
		app.keys = k.data.keys ?? [];
		app.keysMore = !!k.data.hasMore;
	} catch (e) {
		app.loadError = e.message;
	}
	app.loaded = true;
}

let toastId = 0;
export function toast(message, tone = 'ok') {
	const id = ++toastId;
	app.toasts.push({ id, message, tone });
	setTimeout(() => (app.toasts = app.toasts.filter((t) => t.id !== id)), tone === 'error' ? 6000 : 3000);
}

// Resolves true when the person confirms.
export function confirmAction(opts) {
	return new Promise((resolve) => (app.confirm = { ...opts, resolve }));
}

export async function copyLink(key) {
	try {
		await navigator.clipboard.writeText(shareUrl(key));
		toast('Link copied');
	} catch {
		// No clipboard access (denied, or not https): show the link so it can be copied by hand.
		window.prompt("Couldn't copy automatically. Copy the link from here:", shareUrl(key));
	}
}

export async function revokeKey(k) {
	const ok = await confirmAction({
		title: `Revoke the link for “${k.name || 'unnamed'}”?`,
		body: 'Their link stops working within about a minute. You can make them a new one any time.',
		action: 'Revoke link',
	});
	if (!ok) return;
	try {
		await api('DELETE', '/admin/keys/' + encodeURIComponent(k.key));
	} catch (e) {
		toast(e.message, 'error');
		return;
	}
	app.voiding.push(k.key);
	setTimeout(() => {
		app.keys = app.keys.filter((x) => x.key !== k.key);
		app.voiding = app.voiding.filter((x) => x !== k.key);
	}, 420);
	toast(`Revoked “${k.name || 'unnamed'}”`);
}

// ── Display helpers ──

export function shareUrl(key) {
	return `${location.origin}/s/${encodeURIComponent(key)}/`;
}

export function keyStatus(k, now = clock.now) {
	if (!k.expires) return 'live';
	const t = Date.parse(k.expires);
	if (t <= now) return 'expired';
	return t - now <= EXPIRING_WINDOW ? 'expiring' : 'live';
}

export const STATUS_LABEL = { live: 'Live', expiring: 'Expiring', expired: 'Expired' };

const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
const UNITS = [
	['year', 365 * DAY],
	['month', 30 * DAY],
	['week', 7 * DAY],
	['day', DAY],
	['hour', 3_600_000],
	['minute', 60_000],
];
export function relative(iso) {
	if (!iso) return '';
	const diff = Date.parse(iso) - clock.now;
	for (const [unit, ms] of UNITS) {
		if (Math.abs(diff) >= ms) return rtf.format(Math.round(diff / ms), unit);
	}
	return rtf.format(0, 'minute');
}

const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
const thisYearFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' });
const fullFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'full', timeStyle: 'short' });
export function shortDate(iso) {
	if (!iso) return '';
	const d = new Date(iso);
	return (d.getFullYear() === new Date(clock.now).getFullYear() ? thisYearFmt : dateFmt).format(d);
}
export const fullDate = (iso) => (iso ? fullFmt.format(new Date(iso)) : '');

export function originLabel(slug) {
	const o = app.origins.find((x) => x.slug === slug);
	return o ? o.label || o.slug : slug;
}

// ── Theme ──

export const theme = $state({ value: localStorage.getItem(THEME_KEY) || 'system' });

export function effectiveTheme() {
	if (theme.value !== 'system') return theme.value;
	return matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function toggleTheme() {
	theme.value = effectiveTheme() === 'dark' ? 'light' : 'dark';
	localStorage.setItem(THEME_KEY, theme.value);
	applyTheme();
}

export function applyTheme() {
	if (theme.value === 'system') document.documentElement.removeAttribute('data-theme');
	else document.documentElement.dataset.theme = theme.value;
}
