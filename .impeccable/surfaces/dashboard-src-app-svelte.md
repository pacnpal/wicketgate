---
version: 1
slug: "dashboard-src-app-svelte"
primary_target: "dashboard/src/App.svelte"
related_targets: ["dashboard"]
---

Scope: the admin dashboard at /admin (Svelte SPA, hash routes). Mode: Operate.

Audience: one homelab owner, often on a phone. Job: make, send and revoke share links; see what is shared and what is about to expire. Content: origins, access keys, discovered tunnel hostnames. Constraints: strict CSP (no inline style attributes), light and dark theme, phone first-class.

Run: unattended (cloud session; the decision page could not be served to the user). Assigned direction built; challengers weighed in-thread.

## Direction contract

THESIS: Every share link is an admission ticket torn from a roll: a serial number, a venue (the origin), a valid-until date and a stub. The dashboard refuses the category default of grey stat tiles over a grey table; the ticket is the unit the owner issues, reads and voids.

OWN-WORLD: Ticket-roll stock. A deep ink-green shell rail and a pale cool ground; ticket-stock green as the only action colour (raise, from the warm consumer card challenger: the saturated colour appears only where something can be pressed). Amber for expiring soon, ticket red for voided or expired. One system sans throughout; key serials in tabular monospace because they are data. Tickets carry notched corners and a perforated stub line drawn in CSS masks, nothing else is ornamented.

STORY: The owner opens the dashboard, sees how many links are live and which expire soon, issues a new link in one step, copies it from the ticket, and voids a link they no longer want, knowing it stops within about a minute.

FIRST VIEWPORT: Desktop: left rail (Overview, Keys, Origins, Discover, theme toggle, sign out). Main: page title with the primary "New link" button at top right; a row of four plain counts (origins, live links, expiring in 7 days, expired); below, "Expiring soon" as a ticket strip and the setup checklist when origins or keys are missing. Phone: top bar with menu button and "New link"; counts in a 2x2 grid.

FORM: Admission ticket roll, position 6 of the grounded list (1 hotel key rack, 2 cloakroom stubs, 3 backstage laminates, 4 library due-date slips, 5 the literal wicket gate, 6 ticket roll, 7 parking hangtags). seed:aaec39a5e75d29eb. Raise from the airport wayfinding challenger: the overview shows only the next setup step, not the whole manual. Signature move: the issued link is a ticket with a perforated stub; revoking tears the stub off (one 200ms motion, snapped under reduced motion).

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

## Adaptations

- Phone shell: a bottom tab bar replaces the top bar with a menu button. The owner is often on a phone, one-handed; every destination sits in thumb reach and never hides behind a menu. "New link" lives in each page head instead of the bar.
- Counts order: Live, Expiring, Expired, Origins. The owner reads links first; origins change rarely, so that count goes last.
- Links page: tickets at every width, in a grid on desktop, sorted from one menu. The first build used a table on desktop, which was the grey table the THESIS refuses and had no stub to tear.
