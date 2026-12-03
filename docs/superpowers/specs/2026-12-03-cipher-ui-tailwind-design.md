# Cipher — Tailwind + shadcn UI rebuild (design)

Date: 2026-12-03
Status: draft for approval
Scope: frontend styling and component layer only. No backend, API, crypto, or data-model changes.

## Intent

Cipher already has a distinctive warm editorial identity and a working, tested UI. The goal is to make it feel softer, more premium, and quietly alive — and to move the styling system to Tailwind CSS v4 + shadcn/ui so future UI work is fast and consistent.

Success: the app looks authored, not generated. A stranger should read "quiet, private, editorial", not "AI chat template". Every existing flow still works, and all 63 browser E2E checks plus the semantic hooks they assert still pass.

## Goals

- Migrate all styling to Tailwind v4 utility classes with a small token layer.
- Use shadcn/ui primitives for accessible dialog, button, input, textarea, tooltip, scroll area, avatar.
- Apply 21st.dev patterns where they fit: editorial thread, ledger sidebar, one elevated composer, split auth page, grouped search, quiet empty states.
- Improve hierarchy, spacing, mobile metadata, settings structure, and motion.
- Keep and refine the existing palette; no punchy or "AI" colors.
- Preserve every DOM hook, aria label, and behaviour the E2E suite relies on.

## Non-goals

- No new product features (no message search, no reactions, no attachments, no multi-device).
- No backend or crypto changes.
- No new fonts; keep self-hosted Newsreader + system sans.
- Not a full rebrand; no logo, name, or copy overhaul.
- No animation library. Motion is CSS + Radix data-state transitions; no `motion`/GSAP dependency.

## Anti-goals (failure conditions)

- Any neon, purple/blue gradient, glassmorphism, glow-border, sparkle icon, or animated "AI orb".
- Every surface becoming a card with a 20px radius and a shadow.
- Inverted dark user bubbles across the whole thread; zebra-striped chat.
- Motion on high-frequency actions or keyboard navigation; anything that cannot be turned off with `prefers-reduced-motion`.
- A visual result that could be pasted into an unrelated AI product unchanged.
- Breaking a test hook and "fixing" it by weakening the test.

## Constraints

- Vite 7, React 19.1, JavaScript/JSX only (no TypeScript).
- Existing E2E contract in `backend/scripts/browser-test.js` (63 checks): class hooks, aria labels, input names, contrast pairs, no horizontal overflow, reduced motion, mobile pane switching, focus restore in the dialog.
- Split hosting: the SPA is served by Vercel with a strict CSP (`script-src 'self'`, `style-src 'self' 'unsafe-inline'`). No inline scripts, no external assets, no eval. Radix inline positioning styles are allowed.
- 21st.dev registry requires an API key (HTTP 403 without it). Components are used as published references; the code is hand-built with Tailwind + shadcn. If a key is provided later, selected components can be swapped in.
- Security fixes on the current branch are uncommitted and must be preserved.

## Approaches

**A. Keep the hand-written CSS and polish it.** Lowest risk, no stack change, but rejects the explicit request for Tailwind.

**B. Rebuild the component layer on Tailwind v4 + shadcn/ui, using 21st.dev as the reference (chosen).** Medium-sized rewrite of the frontend only. Gains a maintainable utility system and the requested stack. Risks are concentrated in the E2E contract and mobile layout.

A third option — install 21st.dev components verbatim — is not available without an API key, and would still require Tailwind + shadcn, so it collapses into B.

## Visual direction

**One line:** a private reading room, not a dashboard. Warm paper, ink, one deep green accent, serif only where a human voice belongs.

### Palette

Extend the existing tokens; do not invent a new hue family. Values below are final and already measured for WCAG AA.

| Token | Light | Dark | Job |
|---|---|---|---|
| `--bg` | `#f5f2ea` | `#16130f` | page paper |
| `--bg-2` | `#efeade` | `#120f0c` | vignette edge |
| `--surface` | `#fcfaf4` | `#1d1913` | sidebar, thread |
| `--surface-2` | `#eee9dd` | `#282218` | hover, their bubble, wells |
| `--surface-3` | `#e7e0d2` | `#332c1f` | pressed, inset |
| `--surface-raised` | `#fffdf8` | `#221d15` | modal, auth card |
| `--line` | `#ddd6c6` | `#3a3325` | pane/card hairline |
| `--line-soft` | `#e9e3d5` | `#2a2419` | dividers inside cards |
| `--line-strong` | `#c7bfab` | `#4c432f` | decoration only |
| `--line-control` | `#948b78` | `#756c56` | input/control boundary (3.2:1+) |
| `--ink` | `#211d14` | `#ece5d4` | primary text |
| `--ink-muted` | `#6b6354` | `#b3a990` | secondary |
| `--ink-faint` | `#6f6759` | `#a9a08a` | meta (now AA: 4.6 / 6.1) |
| `--ink-ghost` | `#8b8271` | `#8a8170` | decoration only |
| `--accent` | `#17614f` | `#5ea887` | action, focus |
| `--accent-hover` | `#145342` | `#6cb594` | hover |
| `--accent-text` | `#135746` | `#7fc4a2` | accent text on `accent-soft` |
| `--accent-soft` | `#dcebe3` | `#22382d` | own bubble, active row |
| `--accent-line` | `#cfe0d4` | `#2f4d3d` | own bubble edge |
| `--accent-ink` | `#f4f8f5` | `#0f1a14` | text on accent |
| `--danger` | `#a53d2f` | `#e27665` | destructive |
| `--danger-soft` | `#f3dcd7` | `#42231d` | danger well |

No other hues. The only gradient is one static monochrome radial at the top of the page (`#fffdf6` at 50% -12%, transparent 62%; dark: `rgb(126 168 140 / .08)`). It does not move. No `backdrop-filter` except the modal backdrop.

Contrast pairs relied on: ink/surface 16.1; ink-muted/surface-2 4.9; ink-faint/surface-2 4.6; accent/surface 7.0; accent-ink/accent 6.9; accent-text/accent-soft 6.9; ink/accent-soft 13.6; line-control/adjacent 3.2. Dark equivalents all ≥4.4.

### Material

- Page is paper; the app is **two cards on paper** at ≥861px: 10px page padding, 10px gap, 1px `--line` + 14px radius on the sidebar and chat card, `--shadow-1` on the thread only.
- Grain (2.8% light / 4% dark, static) only on `.auth-shell` and `.thread-empty` — paper identity plus radial banding suppression. Never over text above 3%.
- Shadows are warm-tinted, three layers, one light direction (`--shadow-1`, `--shadow-2`); only the composer, thread card and modal cast. Dark shadows include a 1px inset top highlight or they read as holes.
- Radii: 14px surfaces, 10px dialog, 9px controls, 8px rows, pill for status; one documented `4px` tail corner on the last bubble of a run.

### Type

| Role | Family | Size / line | Weight | Tracking |
|---|---|---|---|---|
| Wordmark | serif | 24 / 1.15 | 600 | −0.015em |
| Auth H1 | serif | 30 / 1.15 | 600 | −0.02em |
| Modal H2 | serif | 22 / 1.25 | 600 | −0.01em |
| Thread title | serif | 18 / 1.25 | 600 | −0.01em |
| Message | serif | 16.5 / 1.55 | 400 | 0 |
| UI body | sans | 14.5 / 1.5 | 400 | 0 |
| Secondary | sans | 13 / 1.45 | 400 | 0 |
| Meta | sans | 11.5 / 1.3 | 500 | 0.01em, tabular |
| Overline | sans | 11 / 1.2 | 650 | 0.09em, uppercase |
| Fingerprint | mono | 13 / 1.7 | 500 | 0.05em |

All times, counts and fingerprints use `tabular-nums`. Overlines never exceed 11px. Body text is never below 16px on mobile (prevents iOS focus zoom).

### Composition

- **Auth:** 50/50 hairline split ≥900px. Left: brand, serif headline, one privacy line, static radial wash + grain. Right: 400px form, 44px controls, ink primary button, no card. Mobile: single column, brand block above the form.
- **Shell:** 320px sidebar, fluid thread. No shadows between panes; the thread card is the only raised surface.
- **Sidebar:** identity card (`surface-2`, 14px radius) with a quiet lock + "Key on this device"; keep the masthead `.chip-e2ee` (E2E requires it). 60px ledger rows, avatar 34, active = `accent-soft` + 2px rail; preview = lock + "Sealed", no "You:" prefix; unread = soft accent pill; section label 11/650/0.09em.
- **Thread:** theirs = `surface-2` slab with 1px `--line`; mine = `accent-soft` with `--accent-line`. Max width `min(72%, 540px)`. Group runs by sender within 5 minutes: 8px in-group, 18px between groups, tail corner on the last, meta only on the last of a run. Header subtitle says "decrypted in this browser" once; each bubble gets a 12px padlock + sr-only "Decrypted in browser"; locked copy stays exactly "encrypted for a different device".
- **Composer:** paper cut-out (`--bg`), 1px `--line-control`, 9px radius; 40px send circle; focus = border accent + 1px accent ring, no halo. Keep `.char-count` visible whenever the field is non-empty (E2E), but style it quietly at 11px.
- **Settings:** 520px dialog, 80vh max, four labelled groups (Profile, Encryption key, Password, Danger zone), one sticky footer with Close + Save changes; password fields two-up; fingerprint in mono inside a paper well; danger zone with a `--danger-soft` hairline, not a filled block. Radix Dialog with `onOpenAutoFocus` on the username input.
- **Mobile:** 100dvh, safe-area padding, 52px header, lock icon instead of the chip in the header **only if** `.chat-window .chip-e2ee` is still rendered (keep the chip visually compact); meta forced to one line (hide text labels, keep sr-only); bubbles max 86%; 16px inputs.

### Where polish suggestions conflict with the E2E suite

The suite wins. Two separate reviews produced conflicting advice; resolve as follows:

- **Keep the sidebar `.chip-e2ee`** ("E2EE Active") and the chat header chip, even though two chips is redundant. The test reads `.chip-e2ee` before any thread is open and `.chat-window .chip-e2ee` after.
- **Keep the Log out icon button** (`aria-label="Log out"`), even though Settings also has logout.
- **Keep `.char-count` rendered whenever the textarea is non-empty**, even though a permanent counter is visual chrome.
- **Keep `.message-time` and `.dossier-toggle` in every bubble's DOM**; they can be visually quiet or grouped, but the selectors must resolve.
- **Keep the reduced-motion hard zero** on `.message-bubble` (see the Motion override) rather than a 120ms fade.
- **Keep the exact locked copy** "encrypted for a different device"; do not shorten it.

## Motion

Tokens: `--d-fast 120ms`, `--d-med 180ms`, `--d-modal 240ms`, `--d-exit 150ms`, `--d-enter 420ms` (first paint only), `--stagger 45ms`, existing easings.

| Element | Behaviour |
|---|---|
| Auth entrance | card opacity 300ms; children rise 6px with 20/40/80/120/140ms delays, once |
| Login ↔ Signup | 160ms opacity crossfade, no translate |
| Sidebar row hover | background only, 120ms, `@media (hover:hover)` |
| Sidebar active | `accent-soft` + rail scales from centre, 160ms |
| Message arrive | 240ms `translateY(6px) scale(.985)` → none; own send 160ms; batch stagger 45ms for first 4 only |
| Read receipt | colour 200ms + 1px lift, no reflow |
| Typing | 3px dots, 1200ms loop, 0/160/320ms delays |
| Composer focus | border + 1px ring, 120ms, no halo |
| Dialog | open 240ms rise 10px + scale .98; close 150ms, then unmount |
| Theme switch | icon crossfade only; no page colour tween |

**E2E override (test contract wins):** under `prefers-reduced-motion: reduce`, `.message-bubble` must have `animation-duration` **and** `transition-duration` ≤0.01s. Keep the global duration nuke (or an explicit `.message-bubble` override) even though the motion spec prefers a 120ms fade for other elements. All other reduced-motion rules (no transforms, no loops) still apply.

## Stack and file plan

Foundation:
- `package.json`: `tailwindcss`, `@tailwindcss/vite`, `class-variance-authority`, `clsx`, `tailwind-merge`, `@radix-ui/react-dialog`, `@radix-ui/react-slot`. Start with Dialog/Button/Input/Textarea/Badge only; add Tooltip/ScrollArea/Avatar only if a screen actually uses them. Keep the existing custom `Avatar` and `Icon` unless a swap is demonstrably better.
- `vite.config.js`: add `tailwindcss()`; keep the React plugin.
- `jsconfig.json`: `@/*` → `src/*`.
- `components.json`: JS project (`"tsx": false`), Tailwind v4 config path.
- `src/index.css`: `@import "tailwindcss"`; `@custom-variant dark (&:where([data-theme=dark], [data-theme=dark] *))`; `@theme` mapping to the palette/scale; shadcn semantic variables in **hex/rgb** for both themes; base layer (body, focus-visible, selection, global reduced motion).
- `src/lib/cn.js`.
- `src/components/ui/{button,input,textarea,dialog,badge}.jsx` — hand-written shadcn-style primitives in JSX (no TypeScript).

Screens:
- `Login.jsx`, `Signup.jsx`, `Auth.css` removed (or emptied).
- `ChatLayout.jsx`, `Sidebar.jsx`, `Avatar.jsx`.
- `ChatWindow.jsx`.
- `ProfileModal.jsx`.
- `index.css`, `Chat.css`, `ProfileModal.css` removed after migration; any residual complex rules move into `@layer components` in `index.css`.
- `Icon.jsx` replaced by lucide imports; keep the same `name` API if it reduces churn, otherwise update callers.

## E2E contract to preserve

The browser suite is the hard boundary. Full inventory from `backend/scripts/browser-test.js`:

**Boot / document:** exact `<div id="root"></div>` (no added attributes); `<title>` contains "cipher"; favicon href ends `.svg`; zero `console.error`/`pageerror` in all contexts; no full-page reload during auth or send flows.

**Auth:** `button` text containing `Sign up`; `#auth-title` on signup; real `input[name="username"|"email"|"password"]`; `button[type="submit"]`; `.field > span` texts include `Username`, `Password` (login) and `Username`, `Email`, `Password`, `Avatar URL` (signup); login submit text exactly `Log in`.

**Sidebar:** `.sidebar .wordmark` exactly `Cipher`; `.chip-e2ee` includes `E2EE Active`; `input[name="search-users"][aria-label="Search users"]`; `.list-empty` includes `No conversations`; `.conv-list`; `.conv-row` buttons; `.conv-name` exactly the username with no extra whitespace/text; `.badge` text exactly `1`; `button[aria-label="Settings"|"Log out"]`; theme button aria-label `Light theme`/`Dark theme` matching state.

**Thread / mobile:** `.chat-window .chat-header h2`; `.thread-empty`; `.chat-window .chip-e2ee`; `.message-time`; `.typing-hint` appears/disappears; mobile `.sidebar` visible first (`offsetParent !== null`), `.back-btn` visible after opening a thread and restores the sidebar; `has-thread` lives on `.shell`; sidebar must not be conditionally unmounted.

**Composer / messages:** `textarea[name="message"][aria-label="Message"]`; `.char-count` when non-empty; `.send-btn`; `.message-bubble` + `.bubble-text`; `.read-receipt[data-read="false"|"true"]` on the last bubble; `.dossier-toggle` → `.cipher-dossier` containing `forSender`, `AES-GCM`, `/key id [0-9a-f]{12}…/`, `bytes for you`, `bytes for them`; locked copy exactly `encrypted for a different device`; ≥2 bubbles after reload.

**Settings:** `[role="dialog"]`, `h2#profile-title` inside it, first focus on an `INPUT` on open, `input[name="avatar"]`, button `Save changes` → `.modal-notice`, button `Close` closes.

**Theme/layout:** `data-theme` on `<html>` (light/dark, persisted); no horizontal overflow at 390/768/1440; contrast ≥4.5 for `.bubble-text`/`.message-bubble`, `.me-name`/`.sidebar`, `.send-btn` self-pair; a visible focus ring on the first Tab target; under reduced motion `.message-bubble` animation **and** transition durations ≤0.01s.

**Text the suite depends on:** `Cipher`, `E2EE Active`, `No conversations`, `Log in`, `Sign up`, `Save changes`, `Close`, `1`, `forSender`, `AES-GCM`, `key id …`, `bytes for you`, `bytes for them`, `encrypted for a different device`.

### Implementation risks (must be handled)

- **R1 — Dialog focus.** Radix auto-focuses shadcn's built-in close button, so `activeElement` would be a BUTTON and the test fails. Use `onOpenAutoFocus` to prevent default and focus the username field synchronously.
- **R2 — Color format.** The contrast helper parses only numeric RGB. Use hex/rgb for all shadcn variables and never alpha/`oklch`/`color-mix` on `.message-bubble`, `.sidebar`, `.send-btn`. Transparent backgrounds must compute as exactly `rgba(0, 0, 0, 0)`.
- **R3 — Console silence.** Radix logs an error if `DialogContent` has no description; pass `aria-describedby={undefined}` or a real description. Avoid invalid nesting (button-in-button, p-in-p) and broken avatar URLs.
- **R4 — Reduced motion.** Keep one global `@media (prefers-reduced-motion: reduce)` rule that zeroes animation and transition durations with `!important`. Do not add `transition-*` to `.message-bubble` without it.
- **R5 — Mobile switch.** Keep `.has-thread` on `<main className="shell">`; display the sidebar by default and hide it at ≤860px only when `has-thread`; `.back-btn` hidden desktop, visible mobile.
- **R6 — Scrolling.** Keep `.message-list` as the plain `overflow-y-auto` element with `listRef`. Do not wrap it in Radix ScrollArea.
- **R7 — Overflow.** No `w-screen`/`100vw`; 320px sidebar + fluid thread only above 860px; `min-w-0` + `truncate` on names, titles, preview, fingerprints; bubbles `max-w-[min(78%,560px)]`.
- **R8 — Strict text.** `.conv-name` must contain only the name; `.field` labels must be real `<span>` elements; submit button text exactly `Log in`.
- **R9 — Theme.** Keep `data-theme` and `initTheme()` before render; configure Tailwind's dark variant to the attribute, not `.dark`.
- **R10 — Focus ring.** Keep the global `:focus-visible` outline; never blanket `outline-none`.

Test gaps to ignore: "Sealed message" is not asserted; the avatar-persist check is a no-op; focus restoration was claimed in DESIGN.md but never implemented (Radix fixing it is an improvement); bubble animation duration is not asserted (only the reduced-motion zero).

## Build split (parallel after foundation)

Every implementation agent must use the **context7 MCP** (`tools["context7"]["resolve-library-id"]` → `query-docs`) to verify current Tailwind v4 / shadcn / Radix APIs before writing code; do not rely on memory. Every agent must keep the E2E hooks above, must not touch backend files, and must run `npm run lint` + `npm run build` before reporting.

0. **Foundation agent (sequential):** package/config/tokens/primitives. Must land and build before the rest.
1. **Auth agent:** Login, Signup, auth shell.
2. **Shell/sidebar agent:** ChatLayout, Sidebar, Avatar.
3. **Thread agent:** ChatWindow + message/composer components.
4. **Settings agent:** ProfileModal + dialog composition.
Files are disjoint. No agent runs the browser suite until integration; the coordinator runs the full suite once.

## Verification

- `npm run lint`, `npm run build`.
- Backend: `npm test` (73), `npm run smoke` (9).
- Browser E2E: `npm run browser:test` (63).
- Screenshots at 1440/768/390 in light and dark; inspect against this doc.
- Contrast and no-overflow checks are in the E2E suite; add a manual screenshot review for hierarchy and slop.
- Final design-critique pass before handoff.

## Open decisions (builder may settle)

- Exact shadcn primitive list if a component is unused after implementation (drop it).
- Whether day groups in the sidebar are worth the extra behaviour; default is no for this pass.
- Whether to keep the `Icon` wrapper or import lucide directly; choose the smaller diff.
