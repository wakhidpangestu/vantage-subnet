# Vantage Design Specification

> Brand: **Vantage** (never "Vantage Subnet" in UI copy, navigation, or headings)
> Narrative: **Asynchronous Geo-Vantage Threat & Anti-Cloaking Discovery**
> Tagline: *"See what scanners miss. Stop geo-cloaked drainers."*

## 1. Visual Language & Guardrails

Vantage rejects generic dark-mode cybersecurity tropes in favor of a high-trust editorial intelligence aesthetic built on warm daylight paper, crisp obsidian ink, and high-signal apricot accents.

- **Zero dark-slop:** No `#000000`/`#0A0A0A` page backgrounds, no neon green/cyan terminal glow, no purple gradients, and no heavy glassmorphism.
- **Zero em-dash (`\u2014`):** Never use em-dashes in UI copy, labels, tooltips, or code comments. Use regular hyphens (`-`), colons (`:`), or slashes (`/`).
- **Hairline precision:** Structure comes from `1px` solid borders, `1px` dashed orbital geometry, and generous warm-cream breathing room rather than heavy drop shadows.

## 2. Color Tokens (Aligned with `web/src/app/globals.css`)

| Token | Hex | Usage |
| :--- | :--- | :--- |
| `--color-paper` | `#FAF7F2` | Primary warm cream page canvas |
| `--color-paper-soft` | `#F7F4EE` | Subtle recessed panels and table headers |
| `--color-obsidian` | `#111113` | Obsidian ink for headlines, primary copy, dark pills, code snippets |
| `--color-apricot` | `#F97316` | Primary CTAs, active markers, cloaking detection accents |
| `--color-apricot-bright` | `#FF8A3D` | Selection highlight, badge accents, secondary apricot pills |
| `--color-peach-glow` | `#FDBA74` | Soft warm editorial backdrop tint |
| Surface white | `#FFFFFF` | Elevated cards, inspector panes, data tables |
| Alert paper tint | `#FEF2F2` | Warm-paper light error and offline status callouts (`#991B1B` ink) |
| Threat card tint | `#FFF8F1` | Highlight fill for cloaked regional vantage cards (`#F97316` border) |

## 3. Typography

Pair an authoritative editorial serif for threat-discovery headlines with a crisp geometric sans for UI controls and tabular telemetry.

- **Editorial Serif (`--font-serif`):** `Instrument Serif`, fallback `Georgia, serif`
  - Hero headlines (`text-5xl` to `text-7xl`, tight tracking, color `#111113`)
  - Section headers (`text-3xl` to `text-4xl`)
- **Geometric Sans (`--font-sans`):** `Plus Jakarta Sans`, fallback `system-ui, -apple-system, sans-serif`
  - Body copy, navigation links, form controls, and pill buttons
- **Technical Mono (`--font-mono`):** `JetBrains Mono`, fallback `ui-monospace, SFMono-Regular, monospace`
  - Exclusively for `evidence_hash`, `/24` prefixes, `cloaking_delta`, URLs, witness metadata (IP/DNS/TLS/UTC), and decoded EVM selectors.

## 4. Signature Motifs

### A. Hairline Dashed Orbital Lines
- Concentric SVG rings (`EditorialBackdrop.tsx`) anchored behind the hero and inspector sections.
- Keeps motion subtle with zero heavy blur filters.

### B. Apricot Orange + Obsidian Black Pill Pairs
- Primary actions and metadata tags appear as `rounded-full` pills (`DoublePill`, preset selectors, status badges).
- Primary CTA uses `#111113` fill with `#FAF7F2` text transitioning to `#F97316` hover.

## 5. Core Application Surfaces (`web/src/`)

1. **Header Bar (`TopNav.tsx`):** Sticky `#FAF7F2/88` backdrop with `Vantage` wordmark, Track 1 context divider, nav links (`Inspector`, `Yuma Telemetry`, `Math & Registry`), and the mode status pill (`Live Subnet Miners`, `Single-Host Canary Probe`, or `Simulated Fallback`).
2. **Hero (`page.tsx`):** Editorial serif headline framing the Track 1 prototype and key incentive parameters (`1.0x Residential | 0.25x DC`, `0.000000 Instant Slash`).
3. **Split-Screen Cloaking Inspector (`CloakingInspector.tsx`):**
   - Always keeps `#inspector`, presets, URL input, region selector, **Live HTTP Probe** toggle, and **Run Demo Simulation** action mounted even on probe error.
   - Displays warm-paper inline error alerts with exact HTTP status and FastAPI `detail`, plus an explicit **Load Synthetic Sample** button.
   - **Left Pane (Profile A - Validator Baseline)** vs **Right Pane (Profile B + C - Geo-Miner Vantage)** with witness metadata (`IP`, `DNS`, `TLS`, `UTC`) and decoded selectors.
4. **Telemetry & Threat Feed (`TelemetryBoard.tsx`):**
   - Distinct provenance banners for `onchain_verified`, `local_validator_weight_submitted`, `persisted_local_validator`, `synthetic_cohort`, and `offline_demo` (`API Offline (Showing Local Sample)`).
   - Tri-state Hard Gate and Canary cells (`PASS` / `FAIL` / `Unobserved`, `Witness OK` / `Slashed` / `Unobserved`) with per-miner `network_witness` binding basis badges.
   - Live Threat Feed strip displaying `GET /v1/feed` with relative timestamps and scan counts (or `/24 proofs` when consensus counts are present).
5. **Architecture Overview (`ArchitectureOverview.tsx`):** 3-Profile differential probing summary, 5-factor incentive math, and optional `VantageThreatRegistry.sol` attestation struct.

## 6. Theme Tokens Snippet (`web/src/app/globals.css`)

```css
@theme {
  --font-serif: var(--font-instrument-serif), Georgia, serif;
  --font-sans: var(--font-plus-jakarta), system-ui, -apple-system, sans-serif;
  --font-mono: var(--font-jetbrains-mono), ui-monospace, SFMono-Regular, monospace;

  --color-paper: #FAF7F2;
  --color-paper-soft: #F7F4EE;
  --color-obsidian: #111113;
  --color-apricot: #F97316;
  --color-apricot-bright: #FF8A3D;
  --color-peach-glow: #FDBA74;
}
```
