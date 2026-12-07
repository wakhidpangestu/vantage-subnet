---
name: Vantage
description: Chronometric Transit and Verification Board for Bittensor NetUID 682 Web3 pre-click security.
colors:
  signal-ivory: "#F4F5F7"
  inspection-plate: "#FFFFFF"
  muted-rail: "#E8ECF2"
  hairline-border: "#D0D5DD"
  obsidian-ink: "#0B0D11"
  slate-secondary: "#475467"
  track-cobalt: "#0047FF"
  track-cobalt-hover: "#0039CC"
  track-cobalt-text: "#003AD6"
  track-cobalt-tint: "#EBF0FF"
  track-cobalt-soft: "#C7D7FE"
  clearance-emerald: "#067647"
  clearance-emerald-bg: "#ECFDF3"
  clearance-emerald-border: "#ABEFC6"
  caution-amber: "#B54708"
  caution-amber-bg: "#FFFAEB"
  caution-amber-border: "#FEDF89"
  quarantine-crimson: "#B42318"
  quarantine-crimson-solid: "#D92D20"
  quarantine-crimson-bg: "#FEF3F2"
  quarantine-crimson-border: "#FECDCA"
  anodized-graphite: "#0B0D12"
  graphite-plate: "#131720"
  graphite-muted: "#1B212E"
  graphite-border: "#262E3D"
  graphite-ink: "#F8FAFC"
  graphite-secondary: "#94A3B8"
  graphite-cobalt: "#2563EB"
  graphite-cobalt-hover: "#1D4ED8"
  graphite-cobalt-text: "#60A5FA"
  graphite-cobalt-tint: "#0F2147"
  graphite-cobalt-soft: "#1E3A8A"
typography:
  display:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "3.125rem"
    fontWeight: 700
    lineHeight: 1.06
    letterSpacing: "-0.03em"
  headline:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "2rem"
    fontWeight: 700
    lineHeight: 1.12
    letterSpacing: "-0.025em"
  title:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "1.125rem"
    fontWeight: 600
    lineHeight: 1.25
    letterSpacing: "-0.015em"
  body:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "0.9375rem"
    fontWeight: 400
    lineHeight: 1.65
    letterSpacing: "0em"
  body-sm:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 500
    lineHeight: 1.5
    letterSpacing: "0em"
  ui-sm:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "0.8125rem"
    fontWeight: 500
    lineHeight: 1.45
    letterSpacing: "0em"
  label:
    fontFamily: "Azeret Mono, ui-monospace, monospace"
    fontSize: "0.75rem"
    fontWeight: 500
    lineHeight: 1.4
    letterSpacing: "0em"
  micro-label:
    fontFamily: "Azeret Mono, ui-monospace, monospace"
    fontSize: "0.6875rem"
    fontWeight: 500
    lineHeight: 1.35
    letterSpacing: "0.02em"
rounded:
  badge: "3px"
  plate: "4px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "16px"
  lg: "24px"
  xl: "40px"
components:
  button-primary:
    backgroundColor: "{colors.track-cobalt}"
    textColor: "{colors.inspection-plate}"
    rounded: "{rounded.plate}"
    padding: "0 16px"
    height: "40px"
  button-primary-hover:
    backgroundColor: "{colors.track-cobalt-hover}"
    textColor: "{colors.inspection-plate}"
  button-secondary:
    backgroundColor: "{colors.inspection-plate}"
    textColor: "{colors.obsidian-ink}"
    rounded: "{rounded.plate}"
    padding: "0 16px"
    height: "40px"
  inspection-plate:
    backgroundColor: "{colors.inspection-plate}"
    textColor: "{colors.obsidian-ink}"
    rounded: "{rounded.plate}"
    padding: "20px"
  status-badge-pass:
    backgroundColor: "{colors.clearance-emerald-bg}"
    textColor: "{colors.clearance-emerald}"
    rounded: "{rounded.badge}"
    padding: "2px 8px"
  status-badge-fail:
    backgroundColor: "{colors.quarantine-crimson-bg}"
    textColor: "{colors.quarantine-crimson}"
    rounded: "{rounded.badge}"
    padding: "2px 8px"
---

# Design System: Vantage

## Overview

**Creative North Star: "Chronometric Transit & Verification Board"**

Vantage treats every suspicious Web3 URL as a live cross-border transit dispatch whose truthfulness is proven by arrival physics (200 km/ms fiber RTT bounds), post-quantum witness signatures (Ed25519 + NIST FIPS 204 ML-DSA-65), and channel divergence between US-DC datacenters and decentralized residential miners on Bittensor NetUID 682. The interface is an operational verification instrument shared seamlessly across the Next.js web application (`/`, `/workbench`, `/architecture`) and the 360px Chrome MV3 extension popup (`extension/popup.html`).

The system rejects both dark neon cyber clichés and decorative template scaffolding. Light mode rests on Lacquered Signal Ivory ground with crisp white inspection plates and 1px architectural hairlines; dark mode shifts to Anodized Graphite with stepped luminance plates. Every route and popup surface adheres to one unified token contract so operators move from landing proof to live workbench inspection to browser wallet interception without visual drift.

**Key Characteristics:**
- High-contrast architectural hairlines (1px) and crisp 4px radii across web plates, buttons, inputs, and extension cards.
- Surgical Track Cobalt reserved for verified consensus paths, active route underlines, and primary dispatch actions.
- Semantic status discipline pairing Clearance Emerald and Quarantine Crimson strictly with real pass, warn, and `-32000` block states.
- Zero decorative eyebrows, zero cut-corner bevels, zero crosshair ornaments, zero dot-matrix background noise, and zero em-dashes.

## Colors

The palette balances neutral operational grounds against a single high-authority cobalt accent and WCAG AA+ semantic verification states in both light and dark themes.

### Primary
- **Track Cobalt** (`colors.track-cobalt`): Primary CTA buttons (`Open Workbench`, `Run Dispatch`, `Run Vantage Probe`, `Run Live Scan`), active navigation underlines, and active pipeline stage indicators.
- **Track Cobalt Hover** (`colors.track-cobalt-hover`): Hover and active press state for filled primary buttons.
- **Track Cobalt Text** (`colors.track-cobalt-text` in light, `colors.graphite-cobalt-text` in dark): Accessible link text, active preset chips, and highlighted telemetry metrics.
- **Track Cobalt Tint / Soft** (`colors.track-cobalt-tint`, `colors.track-cobalt-soft`): Active chip fills, highlighted table rows, and text selection backgrounds.

### Neutral
- **Signal Ivory / Anodized Graphite** (`colors.signal-ivory` light, `colors.anodized-graphite` dark): Page canvas ground behind all inspection plates.
- **Inspection Plate / Graphite Plate** (`colors.inspection-plate` light, `colors.graphite-plate` dark): Primary elevated surface for dispatch strips, tables, forms, and extension panels.
- **Muted Rail / Graphite Muted** (`colors.muted-rail` light, `colors.graphite-muted` dark): Table headers, secondary panel headers, and hover fills.
- **Hairline Border / Graphite Border** (`colors.hairline-border` light, `colors.graphite-border` dark): 1px structural dividers and grid cell borders.
- **Obsidian Ink / Graphite Ink** (`colors.obsidian-ink` light, `colors.graphite-ink` dark): Primary headlines, active tab labels, and tabular telemetry values.
- **Slate Secondary / Graphite Secondary** (`colors.slate-secondary` light, `colors.graphite-secondary` dark): Supporting prose, field labels, and inactive navigation links.

### Semantic Verification States
- **Clearance Emerald** (`colors.clearance-emerald`, background `colors.clearance-emerald-bg`, border `colors.clearance-emerald-border`): Live online gateway status, `CLEAR` / `SAFE_PASS` verdicts, and verified Checkpoint #2 items.
- **Caution Amber** (`colors.caution-amber`, background `colors.caution-amber-bg`, border `colors.caution-amber-border`): Datacenter tier warnings, offline gateway fallback notices, and Phase 4 Mainnet R&D badges.
- **Quarantine Crimson** (`colors.quarantine-crimson`, solid `colors.quarantine-crimson-solid`, background `colors.quarantine-crimson-bg`, border `colors.quarantine-crimson-border`): `QUARANTINE -32000` / `CLOAKED` verdicts, critical drainer selector chips, and Hard Gate slashes.

### Named Rules
**The One Signal Rule.** Track Cobalt is reserved strictly for verified consensus indicators, active navigation state, and primary actions. Never scatter cobalt fills across decorative icons or static borders.

**The Semantic Honesty Rule.** Emerald, Amber, and Crimson appear only on real system verdicts, gateway health, and hard-gate outcomes. Never use status hues for branding decoration.

## Typography

**Display & UI Font:** Hanken Grotesk (fallback: system-ui, sans-serif)
**Data & Telemetry Font:** Azeret Mono (fallback: ui-monospace, Consolas, monospace)

**Character:** Hanken Grotesk delivers crisp, single-weight geometric authority with tight display tracking (`-0.03em` floor), while Azeret Mono is reserved strictly for tabular hashes, latencies (`ms`), NetUID/extrinsic identifiers, Yuma weights, and JSON-RPC selectors.

### Hierarchy
- **Display** (700, 36px-50px, line-height 1.06, tracking -0.03em): Primary hero headline on `/`.
- **Headline** (700, 22px-36px, line-height 1.12, tracking -0.025em): Section headers and route page titles on `/workbench` and `/architecture`.
- **Title** (600, 15px-18px, line-height 1.25, tracking -0.015em): Inspection plate headings, table headers, and extension header title.
- **Body** (400, 14px-15.5px, line-height 1.65): Protocol thesis, operator documentation, and FAQ disclosures capped at 65ch-75ch reading measure.
- **Label / Telemetry** (500-600, 11px-13px, tabular-nums): Badges, table cells, timestamps, RTT readouts, and hashes.

### Named Rules
**The 11px Legibility Floor.** No functional UI text, badge, metric label, or extension control may render below 11px.

**The Single-Weight Heading Rule.** Headings use one solid bold weight (`font-bold` / `font-semibold`). Never split headlines into light-plus-bold dual-weight clichés.

**The Data-Only Monospace Rule.** Azeret Mono is used exclusively for technical data, hashes, endpoints, and numeric telemetry, never as a decorative costume on body prose.

## Layout

- **Max Container:** 1440px centered with horizontal padding scaling from 20px (`px-5`) on mobile to 32px (`sm:px-8`) and 40px (`lg:px-10`) on desktop.
- **Top Transit Header:** Fixed 64px (`h-16`) bar with flush 1px bottom hairline, `VantageMark` + wordmark + 3 route links on the left, live gateway status readout + theme toggle + `Open Workbench` CTA on the right.
- **Asymmetric Hero Split:** 12-column grid (`lg:col-span-5` protocol thesis and NetUID 682 facts paired with `lg:col-span-7` interactive Two-Vantage Split Dispatch Strip).
- **Operate Surfaces (`/workbench` and `extension/popup.html`):** Compact headers, zero vertical filler, crisp 1px grid dividers (`gap-px bg-border`) for tabular metric rows, and 360px fixed popup width for Chrome MV3.

## Elevation & Depth

Vantage is a flat, hairline-structured architectural system. Elevation is communicated through tonal surface stepping (Signal Ivory ground `#F4F5F7` to white `#FFFFFF` plates in light mode; Anodized Graphite `#0B0D12` to `#131720` plates in dark mode) paired with 1px structural borders (`#D0D5DD` / `#262E3D`).

### Named Rules
**The Hairline-Only Rule.** Declare depth once via tonal surface contrast and a 1px border. Never stack diffuse drop shadows, colored glows, or hard offset shadows onto plates or cards.

## Shapes

- **Inspection Plates, Inputs, Buttons:** Crisp 4px radius (`4px`).
- **Status Badges & Selector Chips:** Tight 3px radius (`3px`).
- **Brand Mark:** Swept chevron `VantageMark` SVG (`32x32` viewBox) with `currentColor` blade and `var(--signal)` inner wedge, rendered identically in the web header, footer, and Chrome MV3 extension popup.
- **Browser Surfaces:** `::selection` uses Track Cobalt Soft, `:focus-visible` uses a 2px solid Track Cobalt outline with 2px offset, `caret-color` uses Track Cobalt, and scrollbars use thin themed tracks and 4px thumbs.

## Components

### Buttons
- **Shape:** Rectangular architectural control (`4px` radius), `40px` height (`34px` in extension popup).
- **Primary:** Track Cobalt fill (`#0047FF` light / `#2563EB` dark), pure white `#FFFFFF` bold text, hover shifts to deeper cobalt (`#0039CC` / `#1D4ED8`).
- **Secondary:** Surface fill with 1px border, obsidian/graphite ink text, hover shifts border and text to Track Cobalt or muted rail fill.

### Inspection Plates
- **Corner Style:** `4px` radius, `1px` border, zero drop shadow.
- **Header Bar:** Optional muted rail (`bg-muted/45`) top strip separated by a `1px` bottom hairline for dispatch and pipeline controls.
- **Split Diff Panes:** Side-by-side 2-column grid separated by a `1px` vertical rule (`gap-px bg-border`), tinting the residential channel softly in Quarantine Crimson background only when a cloaked drainer is actively detected.

### Inputs & Selects
- **Style:** `40px` height (`34px` in popup), `4px` radius, `1px` hairline border, background fill matching canvas ground, monospace text for URLs and regions.
- **Focus:** Border shifts to Track Cobalt (`var(--signal)`) with accessible `:focus-visible` ring.

### Two-Vantage Split Dispatch Strip (Signature Component)
- Embedded directly in the `/` hero right column and expanded in `/workbench?tab=inspector`.
- Pairs preset chips (`Uniswap App`, `Permit2 Trap`, `Seaport Trap`, `Local Canary`) and a live URL + region form above side-by-side **Channel A (US-DC Datacenter)** and **Channel B (Residential Witness)** arrival ledgers displaying HTTP status, fiber RTT (`ms`), TLS/DOM fingerprint, decoded drainer selectors, and `-32000` quarantine verdict.

## Do's and Don'ts

### Do:
- **Do** keep light and dark tokens synchronized between `web/src/app/globals.css` and `extension/popup.css`.
- **Do** use tabular numerals (`font-variant-numeric: tabular-nums`) on all latencies, weights, block numbers, and deltas.
- **Do** preserve honest separation between live Checkpoint #2 proofs (NetUID 682, ML-DSA-65, 200 km/ms RTT, UID 10001 sandbox) and Phase 4 Mainnet R&D roadmap items.
- **Do** ensure every interactive control has a connected `<label>` or `aria-label`, visible keyboard focus, and `>= 4.5:1` contrast.

### Don't:
- **Don't** place kickers or eyebrows above headings.
- **Don't** use decorative `STEP 01 / 02 / 03 / 04` numbered cards, cut-corner bevels, crosshair corners, or dot-matrix wave backgrounds.
- **Don't** use warm-cream (`#FAF7F2`), orange (`#F97316`), or purple/indigo neon gradients anywhere on web or extension surfaces.
- **Don't** use em-dashes (`\u2014`) in UI copy, code comments, or documentation.
- **Don't** ship functional text below `11px`.
