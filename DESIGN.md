---
name: Vantage
description: Dark Tactile Node-Graph Security Platform for Bittensor NetUID 682 Web3 pre-click security.
colors:
  backdrop: "#000000"
  canvas: "#0e0e10"
  dot: "#232327"
  card-top: "#2b2b2f"
  card-bot: "#1e1e21"
  inner-top: "#262629"
  inner-bot: "#1b1b1e"
  surface: "#1e1e21"
  raised: "#252528"
  hover: "#2e2e33"
  inset: "#1c1c1f"
  field: "#1a1a1d"
  border: "rgba(255, 255, 255, 0.07)"
  border-strong: "rgba(255, 255, 255, 0.13)"
  fg: "#e6e6e8"
  text: "#dcdcde"
  body: "#b9b9be"
  port: "#a3a3a9"
  muted: "#9b9ba1"
  dim: "#6f6f76"
  primary: "#f4f4f5"
  primary-fg: "#0e0e10"
  wire: "#7d7d84"
  wire-on: "#f4f4f5"
  green: "#4ade80"
  mint: "#86efac"
  yellow: "#facc15"
  red: "#f87171"
  blue: "#60a5fa"
  cyan: "#67e8f9"
  brand-orange: "#FF451A"
typography:
  display:
    fontFamily: "Outfit, system-ui, sans-serif"
    fontSize: "clamp(36px, 5.6vw, 88px)"
    fontWeight: 300
    lineHeight: 0.94..1.04
    letterSpacing: "-0.035em"
  headline:
    fontFamily: "Outfit, system-ui, sans-serif"
    fontSize: "clamp(30px, 3.4vw, 50px)"
    fontWeight: 500
    lineHeight: 1.04..1.12
    letterSpacing: "-0.03em"
  brand-wordmark:
    fontFamily: "Space Grotesk, Outfit, sans-serif"
    fontSize: "18px"
    fontWeight: 700
    letterSpacing: "-0.04em"
  body:
    fontFamily: "Outfit, system-ui, sans-serif"
    fontSize: "14px..16px"
    fontWeight: 400
    lineHeight: 1.6
  mono:
    fontFamily: "Geist Mono, ui-monospace, monospace"
    fontSize: "11.5px..13px"
    fontWeight: 400..600
rounded:
  card: "18px"
  inner: "12px"
  tile: "10px"
  chip: "8px"
  pill: "9999px"
---

# Design System: Vantage (Luora-Calibrated Dark Tactile Node-Graph System)

## Overview

Vantage is built around a dark obsidian canvas (`#000000` ambient backdrop + `#0e0e10` `.dot-grid` stages), double-walled metallic gradient node cards (`#2b2b2f` to `#1e1e21` outer frame wrapping `#1c1c1f` to `#131315` inner surface), crisp SVG cubic Bezier port wiring, and semantic emerald/red underglow rings representing live Bittensor NetUID 682 security execution across web (`/`, `/workbench`, `/architecture`) and Chrome MV3 (`extension/popup.html`).

## Brand Identity (`03 Kinetic Vector`)

- **Logo Emblem (`VantageMark`):** Geometric rounded-vertex V path (`M14 22L31 56Q36 66 42 56L55 34`) paired with Signal Orange (`#FF451A`) target dot at `(64.5, 18.2)`.
- **Wordmark:** Lowercase `vantage` set in `Space Grotesk` `700`, `letter-spacing: -0.04em`.
- **Assets:** `web/public/brand/vantage-kinetic-vector-{dark,light,mono,app-icon}.svg`, `web/src/app/icon.svg`, and `extension/icons/icon-{16,32,48,128}.png`.

## Color & Luminance Discipline

- **Backdrop & Canvas:** Fixed pure `#000000` with subtle overhead ambient wash (`rgba(200, 205, 220, 0.09)`), stepped up to `#0e0e10` + `#232327` `22px` dot grids inside node stages.
- **Double-Walled Surfaces:** Outer card gradient (`#2b2b2f` -> `#1e1e21`) with `1px` `rgba(255,255,255,0.07)` border; inner inset well (`#1c1c1f` -> `#131315`) with `1px` inner border.
- **Specular Pill Chrome (`.hdr-pill.lit`):** Diagonal `135deg` white highlight rim border-box gradient for primary app launch and toolbar actions.
- **Action Mint (`#86efac` on `#0e0e10`):** Used strictly for live executable run triggers (`Run · probe`, `Run · quarantine`, `Run Live Scan`).
- **Semantic Status:** Emerald (`#4ade80`), Amber (`#facc15`), Coral Red (`#f87171`), and Port Blue (`#60a5fa`) appear strictly on live verdict telemetry, Hard Gate results, and port wires.

## Constraints

- Strictly zero em-dashes (`\u2014`) across all UI copy, docs, comments, and commits.
- Strictly zero `sidecar://` links or desktop-only chrome inside app panels.
- Functional UI copy maintains readable contrast (`>= 4.5:1` on dark `#0e0e10` / `#131315` grounds).
