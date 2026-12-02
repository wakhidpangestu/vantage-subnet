# Vantage Design Specification

> Brand: **Vantage** (never "Vantage Subnet" in UI copy, navigation, or headings)  
> Narrative: **Asynchronous Geo-Vantage Threat & Anti-Cloaking Discovery**  
> Tagline: *"See what scanners miss. Stop geo-cloaked drainers."*

## 1. Visual Language & Guardrails

Vantage rejects generic dark-mode cybersecurity tropes in favor of a high-trust editorial intelligence aesthetic built on warm daylight paper, crisp obsidian ink, and high-signal apricot accents.

- **Zero dark-slop:** No `#000000`/`#0A0A0A` backgrounds, no neon green/cyan terminal glow, no purple gradients, and no heavy glassmorphism.
- **Zero em-dash (`\u2014`):** Never use em-dashes in UI copy, labels, tooltips, or code comments. Use regular hyphens (`-`), colons (`:`), or slashes (`/`).
- **Hairline precision:** Structure comes from `1px` solid borders, `1px` dashed orbital geometry, and generous warm-cream breathing room rather than drop shadows.

## 2. Color Tokens

| Token | Hex | Usage |
| :--- | :--- | :--- |
| `--bg-canvas` | `#FAF7F2` | Primary warm cream page canvas |
| `--bg-surface` | `#FFFFFF` | Elevated cards, inspector panes, data tables |
| `--bg-recessed` | `#F3EFE6` | Subtle recessed panels, code/ABI blocks, table headers |
| `--ink-primary` | `#111113` | Obsidian black for headlines, primary copy, dark pills |
| `--ink-secondary` | `#57534E` | Supporting descriptions, metadata labels |
| `--ink-muted` | `#78716C` | Timestamps, axis ticks, secondary captions |
| `--accent-apricot` | `#F97316` | Primary CTAs, active pills, cloaking detection markers |
| `--accent-apricot-hover` | `#EA580C` | Hover state for primary apricot actions |
| `--accent-apricot-tint` | `#FFF7ED` | Highlight fill for cloaked drainer callouts |
| `--border-hairline` | `#E7E2D8` | `1px solid` card and table dividers |
| `--border-orbital` | `#D6CFC2` | `1px dashed` concentric orbital rings and guide lines |
| `--status-clean-fg` | `#15803D` | Baseline `200 OK` / Hard Gate pass text (`#F0FDF4` bg) |
| `--status-danger-fg` | `#B91C1C` | Active drainer payload text (`#FEF2F2` bg) |

## 3. Typography

Pair an authoritative editorial serif for threat-discovery headlines with a crisp geometric sans for UI controls and tabular telemetry.

- **Editorial Serif (`--font-serif`):** `Instrument Serif` or `Newsreader`, fallback `Georgia, serif`
  - Hero headlines (`44px - 56px`, line-height `1.05`, letter-spacing `-0.02em`, color `#111113`)
  - Section headers (`28px - 36px`, line-height `1.15`, weight `400` or `500`)
- **Geometric Sans (`--font-sans`):** `Plus Jakarta Sans` or `DM Sans`, fallback `system-ui, sans-serif`
  - Body copy (`15px - 16px`, line-height `1.6`, color `#57534E`)
  - Navigation, form inputs, pill buttons, and table headers (`12px - 14px`, weight `500 - 600`)
- **Technical Mono (`--font-mono`):** `JetBrains Mono`, fallback `ui-monospace, monospace`
  - Exclusively for `evidence_hash`, `/24` ASN prefixes, `cloaking_delta`, URLs, and decoded ABI calls (`Permit2`, `setApprovalForAll`, `eth_sendTransaction`).

## 4. Signature Motifs

### A. Hairline Dashed Orbital Lines
- Concentric SVG rings (`stroke="#D6CFC2"`, `stroke-width="1"`, `stroke-dasharray="4 4"`, `fill="none"`) anchored behind the hero URL probe and Geo-Vantage map.
- Center anchor represents the **US Datacenter Baseline**; outer orbits place **APAC**, **LATAM**, and **EU Residential** vantages with small `#F97316` and `#111113` orbital node dots (`6px - 8px`).
- Keep motion subtle (slow CSS rotation or gentle pulse on active async scan) with zero heavy blur filters.

### B. Apricot Orange + Obsidian Black Pill Pairs
- Primary actions and comparative states appear as side-by-side `rounded-full` (`9999px`) pill pairs:
  - **Primary Action Pill:** `#F97316` fill, `#FFFFFF` text (`Run Async Probe`, `Cloaked: APAC Residential`)
  - **Paired Counterpart Pill:** `#111113` fill, `#FAF7F2` text (`Load Canary Demo`, `Baseline: US Datacenter`)
- Secondary filter or metadata pills use `#FFFFFF` fill with `1px solid #E7E2D8` border and `#111113` text.

## 5. Core Application Surfaces (`web/`)

1. **Header Bar:** Sticky `#FAF7F2/90` backdrop with `Vantage` serif wordmark, minimal nav links (`Inspector`, `Orbital Feed`, `Incentives`), and an apricot/obsidian status pill indicating live async discovery.
2. **Hero & Async Probe Input:** Editorial serif headline framing **Asynchronous Geo-Vantage Threat & Anti-Cloaking Discovery**, single-line URL input (`https://...`) with `#F97316` + `#111113` pill CTA pair, and concentric dashed orbital rings in the background.
3. **Split-Screen Cloaking Inspector:**
   - **Left Pane (Profile A - US Datacenter Baseline):** `#FFFFFF` surface, `#E7E2D8` border, clean status pill (`Clean 200 OK`), sanitized DOM snapshot.
   - **Right Pane (Profile C - Regional Residential + Mock Wallet):** `#FFFFFF` surface with `1px solid #F97316` accent border and `#FFF7ED` header tint, displaying `cloaking_delta`, decoded drainer ABI signals, and verifiable `evidence_hash`.
4. **Vantage Consensus & Hard Gate Ledger:** Clean hairline table listing region, ASN tier (`1.0x` Residential vs `0.25x` Datacenter), `/24` Sybil cluster weight, Hard Gate verdict, and EMA weight.

## 6. CSS Variable Snippet

```css
:root {
  --bg-canvas: #FAF7F2;
  --bg-surface: #FFFFFF;
  --bg-recessed: #F3EFE6;
  --ink-primary: #111113;
  --ink-secondary: #57534E;
  --ink-muted: #78716C;
  --accent-apricot: #F97316;
  --accent-apricot-hover: #EA580C;
  --accent-apricot-tint: #FFF7ED;
  --border-hairline: #E7E2D8;
  --border-orbital: #D6CFC2;
}
```
