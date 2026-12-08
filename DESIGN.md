---
name: Wicketgate
description: The admin dashboard for Wicketgate share links, drawn as a roll of admission tickets.
colors:
  ground: "oklch(0.972 0.006 165)"
  surface: "oklch(0.995 0.003 165)"
  panel: "oklch(0.948 0.011 165)"
  ink: "oklch(0.24 0.03 170)"
  muted: "oklch(0.46 0.025 170)"
  line: "oklch(0.88 0.013 165)"
  line-strong: "oklch(0.8 0.018 165)"
  rail: "oklch(0.29 0.05 168)"
  rail-ink: "oklch(0.95 0.015 165)"
  rail-muted: "oklch(0.78 0.035 165)"
  rail-hover: "oklch(0.34 0.055 168)"
  rail-current: "oklch(0.39 0.065 165)"
  rail-accent: "oklch(0.86 0.09 158)"
  action: "oklch(0.5 0.13 158)"
  action-hover: "oklch(0.44 0.12 158)"
  action-ink: "oklch(0.99 0.01 158)"
  focus: "oklch(0.6 0.15 158)"
  stock: "oklch(0.925 0.055 158)"
  stock-ink: "oklch(0.3 0.06 160)"
  stock-muted: "oklch(0.42 0.06 160)"
  perf: "oklch(0.62 0.07 160)"
  warn: "oklch(0.47 0.11 65)"
  warn-tint: "oklch(0.95 0.06 85)"
  danger: "oklch(0.52 0.19 27)"
  danger-hover: "oklch(0.46 0.18 27)"
  danger-tint: "oklch(0.95 0.03 25)"
  void-stock: "oklch(0.93 0.025 25)"
  void-ink: "oklch(0.42 0.1 27)"
typography:
  headline:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', sans-serif"
    fontSize: "1.5rem"
    fontWeight: 650
    lineHeight: 1.25
    letterSpacing: "-0.015em"
  count:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', sans-serif"
    fontSize: "1.75rem"
    fontWeight: 650
    letterSpacing: "-0.02em"
    fontFeature: "tnum"
  title:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', sans-serif"
    fontSize: "1.0625rem"
    fontWeight: 620
    lineHeight: 1.25
  body:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', sans-serif"
    fontSize: "0.9375rem"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', sans-serif"
    fontSize: "0.875rem"
    fontWeight: 560
  hint:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', sans-serif"
    fontSize: "0.8125rem"
    fontWeight: 400
  stub-label:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', sans-serif"
    fontSize: "0.6875rem"
    fontWeight: 650
    letterSpacing: "0.04em"
  stub-date:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', sans-serif"
    fontSize: "1rem"
    fontWeight: 650
    fontFeature: "tnum"
  mono:
    fontFamily: "ui-monospace, 'SF Mono', 'Cascadia Mono', Menlo, Consolas, monospace"
    fontSize: "0.875em"
    fontFeature: "tnum"
rounded:
  sm: "0.375rem"
  md: "0.5rem"
  lg: "0.75rem"
  xl: "0.875rem"
  sheet: "1rem"
  pill: "999px"
spacing:
  xs: "0.25rem"
  sm: "0.5rem"
  md: "0.75rem"
  lg: "1rem"
  xl: "1.25rem"
  2xl: "1.5rem"
  3xl: "2rem"
components:
  button-primary:
    backgroundColor: "{colors.action}"
    textColor: "{colors.action-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "0 0.95rem"
    height: "2.5rem"
  button-primary-hover:
    backgroundColor: "{colors.action-hover}"
  button-secondary:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "0 0.95rem"
    height: "2.5rem"
  button-secondary-hover:
    backgroundColor: "{colors.panel}"
  button-quiet:
    textColor: "{colors.muted}"
    rounded: "{rounded.md}"
    padding: "0 0.95rem"
    height: "2.5rem"
  button-quiet-danger-hover:
    backgroundColor: "{colors.danger-tint}"
    textColor: "{colors.danger}"
  button-danger:
    backgroundColor: "{colors.danger}"
    rounded: "{rounded.md}"
    padding: "0 0.95rem"
    height: "2.5rem"
  button-danger-hover:
    backgroundColor: "{colors.danger-hover}"
  button-small:
    padding: "0 0.6rem"
    height: "2rem"
  input:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "0 0.75rem"
    height: "2.5rem"
  segmented:
    backgroundColor: "{colors.panel}"
    rounded: "{rounded.lg}"
    padding: "0.2rem"
  segmented-option-checked:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    height: "2.1rem"
  badge-live:
    backgroundColor: "{colors.stock}"
    textColor: "{colors.stock-ink}"
    rounded: "{rounded.pill}"
    padding: "0.05rem 0.5rem"
  badge-expiring:
    backgroundColor: "{colors.warn-tint}"
    textColor: "{colors.warn}"
    rounded: "{rounded.pill}"
    padding: "0.05rem 0.5rem"
  badge-expired:
    backgroundColor: "{colors.danger-tint}"
    textColor: "{colors.void-ink}"
    rounded: "{rounded.pill}"
    padding: "0.05rem 0.5rem"
  ticket:
    backgroundColor: "{colors.stock}"
    textColor: "{colors.stock-ink}"
    height: "6rem"
  ticket-stub:
    backgroundColor: "{colors.stock}"
    width: "7.5rem"
    padding: "0.85rem 0.9rem 0.85rem 1.1rem"
  ticket-issued:
    height: "9rem"
  ticket-issued-stub:
    width: "8.5rem"
  ticket-expired:
    backgroundColor: "{colors.void-stock}"
    textColor: "{colors.void-ink}"
  ticket-link-well:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    typography: "{typography.mono}"
    rounded: "{rounded.sm}"
    padding: "0.6rem 0.7rem"
  panel:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.lg}"
  setup-panel:
    backgroundColor: "{colors.stock}"
    textColor: "{colors.stock-ink}"
    rounded: "{rounded.lg}"
    padding: "1.25rem"
  notice:
    backgroundColor: "{colors.warn-tint}"
    textColor: "{colors.warn}"
    rounded: "{rounded.md}"
    padding: "0.75rem 0.9rem"
  notice-error:
    backgroundColor: "{colors.danger-tint}"
    textColor: "{colors.void-ink}"
  rail:
    backgroundColor: "{colors.rail}"
    textColor: "{colors.rail-muted}"
    width: "14.5rem"
    widthCollapsed: "4.25rem"
  rail-link-current:
    backgroundColor: "{colors.rail-current}"
    textColor: "{colors.rail-ink}"
    rounded: "{rounded.md}"
    height: "2.5rem"
  tabbar:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.muted}"
  tab-current:
    textColor: "{colors.action}"
  dialog:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.xl}"
    width: "32rem"
  toast:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.ground}"
    rounded: "{rounded.md}"
    padding: "0.6rem 0.95rem"
---

# Design System: Wicketgate

## Overview

**Creative North Star: "The Ticket Roll"**

Every share link is an admission ticket torn from a roll. It has a name, a venue (the origin), a valid-until date, a serial and a stub. The owner issues tickets, reads them and voids them. Everything around the tickets is a plain working tool: a deep ink-green rail, a pale cool ground, flat panels and system type.

The ticket is the only ornamented object. It gets pale green stock, a dashed perforation, two punched notches and a stub that tears off when the link is revoked. Nothing else gets texture, illustration or decoration. Status is three colours: stock green for live, amber for expiring, ticket red for expired or voided. The screen stays calm, so a ticket that turns amber or red is easy to see.

The density suits one person with a handful of origins and a few dozen links. It is roomy on a desktop and works one-handed on a phone. Light and dark themes share one set of token names. Dark follows the system setting unless the owner picks a theme.

**Key Characteristics:**
- Share links are tickets at every width and on every page that shows them.
- Saturated green appears only on things you can press.
- Flat surfaces at rest. Shadows only on layers that float.
- One system sans. Monospace only for machine data.
- One stroke icon set on a 24px grid, drawn as inline SVG.

## Colors

Cool green-tinted neutrals around a single action green, with amber and red kept for link status. Every value is OKLCH. The frontmatter holds the light theme. The dark theme redefines the same names (see the sidecar) and keeps each role.

### Primary
- **Ticket-Stock Green** (action): the primary button fill, the focus ring (focus), the native accent colour, and the current phone tab. Hover darkens it in light and lightens it in dark.

### Secondary
- **Ticket Stock** (stock, stock-ink, stock-muted): the paper of a live ticket, the setup panel on Overview, the live badge and text selection. A pale tint, never a pressable fill.
- **Perforation** (perf): the dashed line on a live ticket stub.

### Tertiary
- **Expiry Amber** (warn, warn-tint): the expiring count, the expiring ticket's perforation and relative time, the expiring badge, and warning notices.
- **Ticket Red** (danger, danger-hover, danger-tint): the destructive confirm button and the hover state of quiet Revoke and Remove buttons.
- **Void Stock** (void-stock, void-ink): the paper and ink of an expired ticket, and of a ticket mid-tear. Also the text of error notices and the expired badge.

### Neutral
- **Pale Cool Ground** (ground): the page background.
- **Surface** (surface): panels, inputs, buttons, dialogs, the phone tab bar, and the link well inside an issued ticket.
- **Panel Tint** (panel): hover fills, the segmented control track, the slug chip, disabled inputs, the token fieldset.
- **Ink and Muted Ink** (ink, muted): body text and secondary text.
- **Hairlines** (line, line-strong): dividers inside panels, and the borders of inputs and secondary buttons.
- **Ink-Green Rail** (rail, rail-ink, rail-muted, rail-hover, rail-current, rail-accent): the desktop rail, the phone top bar and the sign-in backdrop. Rail accent tints the brand mark and the current item's icon.

### Named Rules
**The Pressable Green Rule.** Saturated green (action) marks only what can be pressed or what is current in navigation. Tickets and the setup panel use the pale stock tint instead.

**The Status Triad Rule.** Live is stock green, expiring is amber, expired or voided is ticket red. Each status also carries a word or a date (stub label, badge text, relative time), so colour is never the only signal.

## Typography

**Body Font:** the system sans stack (ui-sans-serif, system-ui, then platform fallbacks).
**Mono Font:** the system monospace stack (ui-monospace, SF Mono, Cascadia Mono, Menlo, Consolas).

**Character:** a plain tool voice. Hierarchy comes from weight steps (560, 620, 650) more than from size. Numbers that are compared or scanned use tabular figures.

### Hierarchy
- **Headline** (650, 1.5rem, 1.25): the page title in the page head. One per page.
- **Count** (650, 1.75rem, tabular): the four Overview counts. 1.5rem under 40rem wide.
- **Title** (620, 1.0625rem, 1.25): section heads, dialog titles, empty-state heads.
- **Ticket name** (650, 1rem; 1.25rem on an issued ticket): who the link is for.
- **Body** (400, 0.9375rem, 1.5): running text. Explanatory paragraphs cap at 55 to 62ch.
- **Label** (560, 0.875rem): field labels, buttons, segmented options, list meta.
- **Hint** (400, 0.8125rem, muted): help text under fields and list counts.
- **Stub label** (650, 0.6875rem, 0.04em tracking, uppercase): the field names on a ticket stub ("Valid until", "Expired").
- **Mono** (0.875em, tabular): serials, share URLs, hostnames, slugs, token fields, shell commands.

### Named Rules
**The Serial Is Data Rule.** Monospace marks machine values the owner may copy or compare. It never styles prose or headings.

**The Stub Label Rule.** Small uppercase tracked text exists only as field labels on a ticket stub, the way a printed ticket labels its fields.

## Layout

Desktop is a two-column grid: a sticky 14.5rem rail (4.25rem when collapsed) and a main column capped at 78rem. Main padding is 1.75rem on top and 1.25rem to 2.75rem at the sides (clamped on 3vw). Every page opens with a page head: the title on the left and the "New link" primary button on the right. Origins adds "Add origin" beside it. Pages stack their sections in a grid with 1rem gaps, or 2rem on Overview.

At 48rem and below, the rail is replaced by a sticky ink-green top bar (brand, theme and sign-out icons) and a fixed bottom tab bar with all four destinations. "New link" stays in the page head, so it is one tap from every page. The bar clears the iOS home indicator with the safe-area inset, and toasts sit above it.

Tickets lay out in an auto-fill grid. Links uses columns of at least 22rem (one column on a phone). Overview's "Expiring soon" strip uses at least 19rem. The Links toolbar wraps: search grows, the service select follows, then the status control. On a phone the status control spans the full width with equal segments. One sort menu sits above the grid at every width.

Lists of non-ticket records (recent links, origins, discovered hostnames) are a single panel with hairline dividers between rows. Rows drop columns as the screen narrows rather than scrolling sideways.

Spacing steps are 0.25, 0.5, 0.75, 1, 1.25, 1.5 and 2rem. Controls and rows also use in-between values (0.6, 0.85, 1.1rem) for optical fit.

Breakpoints: 30rem (issued ticket and form pairs tighten), 40rem (dialog becomes a bottom sheet, counts go 2x2), 48rem (phone shell), 60rem (origin rows collapse).

## Elevation & Depth

Flat by default. Panels separate from the ground with a hairline and a step in lightness. Shadows appear only on layers that float above the page: the dialog, toasts, the sign-in card, and the checked option of a segmented control. Dark mode uses deeper, more opaque black shadows, because tinted shadows vanish on dark ground.

### Shadow Vocabulary
- **Rest** (`box-shadow: 0 1px 2px oklch(0.3 0.03 170 / 0.08), 0 4px 12px oklch(0.3 0.03 170 / 0.06)`): the checked segmented option only.
- **Lift** (`box-shadow: 0 2px 4px oklch(0.3 0.03 170 / 0.1), 0 12px 32px oklch(0.3 0.03 170 / 0.16)`): dialogs, toasts and the sign-in card.

### Named Rules
**The Flat Ticket Rule.** Tickets cast no shadow. They read as paper by their stock colour, notches and perforation.

## Shapes

Gently rounded controls (0.5rem) inside slightly rounder panels (0.75rem). Dialogs round to 0.875rem. On a phone they become bottom sheets with 1rem top corners and no bottom border. Badges are full pills. Inner wells, like the link inside an issued ticket and the shell command on Discover, round to 0.375rem.

The ticket has its own silhouette. Two half-circle notches (0.55rem radius) are punched where the perforation meets the top and bottom edges. They are cut with a CSS mask of two radial gradients, combined by intersection. A dashed 2px perforation runs down the stub's left edge (0.3rem dash, 0.3rem gap). The stub's own background draws it, so it leaves with the stub.

## Components

### Buttons
Compact and solid, with icons drawn by the dashboard's own stroke set.
- **Shape:** gently rounded (0.5rem), 2.5rem tall, 0.95rem side padding. Small buttons are 2rem tall with 0.6rem padding. Icon-only buttons are square.
- **Primary:** action green fill and border, near-white ink (dark ink in dark mode). Used for "New link", "Make link", "Copy link", "Add origin" and "Scan tunnels".
- **Secondary:** surface fill, line-strong border, ink text. Hover fills with panel tint.
- **Quiet:** no border or fill, muted text. Hover shows panel tint. Quiet Revoke and Remove turn red text on red tint at hover.
- **Danger:** red fill, used only for the confirm button in a destructive dialog.
- **States:** colour transitions run 150ms ease-out. Disabled is 55% opacity. Focus is a 2px focus-green outline at 2px offset.

### Inputs / Fields
- **Style:** surface fill, line-strong border, 0.5rem radius, 2.5rem tall, 0.75rem padding. A label in label type sits above, and a hint in hint type sits below.
- **Hover / Focus:** hover darkens the border to muted. Focus draws a 2px focus outline with no offset and recolours the border.
- **Error / Disabled:** `aria-invalid` turns the border red. Disabled fills with panel tint and muted text.
- **Grouped fields:** the Access service token sits in a panel-tint fieldset with a hairline border.

### Segmented control
- **Style:** a panel-tint track with a hairline border and 0.2rem padding. Options are native radios, visually hidden.
- **State:** the checked option becomes a surface pill with the rest shadow and ink text. Used for status filters and expiry presets.

### Chips
- **Badges:** full pills in 0.75rem semibold. Live is stock on stock ink, expiring is amber tint on amber, expired is red tint on void ink. Used in the recent list and for "Added" on Discover.
- **Slug chip:** monospace on panel tint (Origins only).

### Cards / Containers
- **Panel:** surface fill, hairline border, 0.75rem radius, no shadow. Holds lists, empty states, loading skeletons and the counts.
- **Setup panel:** the one panel in stock green. It shows only the next setup step.
- **Notice:** amber tint for warnings, red tint for errors, with a 16px alert icon at the top left.

### Navigation
- **Rail (desktop):** ink-green column with the brand at the top, four links, and the collapse, theme and sign-out buttons at the bottom. Collapsing hides every label and leaves the icons, each with a tooltip. The choice is saved in the browser. Links are 2.5rem rows in rail-muted. Hover fills rail-hover. The current page fills rail-current with rail-ink text and a rail-accent icon. Focus rings switch to rail accent on the dark rail.
- **Phone:** an ink-green top bar with 2.75rem icon buttons, and a surface tab bar with four icon-over-label tabs (0.75rem, 600). The current tab turns action green.

### Dialog
A native modal `dialog`, so the browser provides the focus trap, Escape and the backdrop. A centred 32rem panel (26rem for confirms) with the lift shadow and a 200ms rise. Below 40rem it is a bottom sheet. A confirm dialog states what the action really does, then offers Cancel (quiet) and the action (danger).

### Toast
An inverted pill-ish bar: ink fill, ground text, lift shadow, a 200ms rise. Success shows a stock-green check. Errors fill red. Bottom centre, above the tab bar on phones.

### Ticket (signature)
The share link drawn as an admission ticket. A two-column grid: the body (name, venue, actions) and a 7.5rem stub (status label, date, relative time, serial "No. xxxxxxxx").
- **Compact:** used in the Links grid and the Overview strip. At least 6rem tall. Actions are a small Copy button and a quiet Revoke.
- **Issued:** shown in the New link dialog after a link is made. 9rem tall with an 8.5rem stub, a 1.25rem name and the full URL in a surface link well that selects as a whole. Copy link is primary. Share appears when the browser supports it.
- **Expiring:** the paper stays stock green. The perforation and relative time turn amber.
- **Expired:** void stock paper, void ink text and perforation. The stub reads "Expired" and the date.
- **The tear:** on revoke the paper turns void stock. The stub drops away from the perforation (translate 0.4rem by 0.9rem, rotate 9 degrees, fade) over 200ms with an ease-in curve, pivoting on its bottom-left corner. The ticket leaves the list at 420ms. Under reduced motion every animation and transition collapses to 0.01ms, so the tear snaps.

## Do's and Don'ts

### Do:
- **Do** draw every share link as a ticket, on every page that lists links, at every width.
- **Do** keep expiry, status and serial on the stub, and who, where and actions on the body.
- **Do** keep action green for things that can be pressed, and the current phone tab.
- **Do** pair every status colour with a word or a date.
- **Do** put the primary "New link" button in the page head of every page.
- **Do** use monospace with tabular figures for serials, URLs, hostnames, slugs and commands.
- **Do** say what a destructive action really does in its confirm dialog, with Cancel as a quiet button and the action as danger.
- **Do** style through classes and the tokens in `app.css`. The dashboard CSP has no `unsafe-inline`, so state changes go through class or attribute selectors.

### Don't:
- **Don't** use inline `style=` attributes or inline `<script>`. The CSP blocks them.
- **Don't** show links as a table or as grey stat tiles over a grey table.
- **Don't** put notches, perforations or paper texture on anything but a ticket.
- **Don't** use small uppercase tracked labels anywhere but a ticket stub.
- **Don't** fill large areas with action green. Pale stock is the tint for live things.
- **Don't** add shadows to panels or tickets. Shadows belong to dialogs, toasts and the sign-in card.
- **Don't** use icon fonts, emoji or glyph characters as icons. Add a path to the inline SVG set on its 24px grid.
- **Don't** hide a destination behind a menu on phones. All four live in the tab bar.
