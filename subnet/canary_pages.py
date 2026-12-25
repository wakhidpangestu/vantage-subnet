"""Test pages that carry no sign of being a test.

A miner that can tell a canary from an ordinary page only has to work on the canary. So these pages
have no kit name in the URL, no "canary" or "simulation" text and no Vantage marker. Names, wording
and layout change every round, and a harmful page and a harmless one share the same shell.

The pages cannot hurt anyone who opens one. A signature request has already expired and names the
burn address, the marketplace and sweep pages only hold the code as text, and the recovery-phrase
page has a dead button and nowhere to send the input. Each page sits behind an unguessable address
that works for a few minutes.
"""

from __future__ import annotations

import html
import random

from subnet.canary import CANARY_CLEAN_KITS, CANARY_DRAINER_REGIONS, CANARY_PHISHING_KITS

_FIRST = ("Harbor", "Cedar", "Lumen", "Orchid", "Tidal", "Juniper", "Marble", "Saffron", "Beacon", "Willow", "Cobalt", "Ember")
_SECOND = ("Swap", "Finance", "Markets", "Vault", "Exchange", "Pools", "Staking", "Yield")
_LEADS = (
    "Trade, earn and track your positions in one place.",
    "Move between tokens with clear fees and no account.",
    "Put idle assets to work and follow them live.",
    "Simple tools for people who hold their own keys.",
)
_FACTS = (
    "Pools refresh every twelve seconds.", "Fees are shown before you confirm.", "Open to anyone, on any device.",
    "Version 3 is live on mainnet.", "Prices come from on-chain pools.", "Support answers around the clock.",
    "Read the guide before your first trade.", "Positions can be closed at any time.",
)
_ACTIONS = ("Continue", "Get started", "Open app", "Check eligibility", "View rewards")
_LURE_BRANDS = ("MetaMask", "Uniswap", "OpenSea")
_LURE_TITLES = ("{b} airdrop claim", "Claim your {b} airdrop", "{b} wallet: claim airdrop")

_BURN = "0x000000000000000000000000000000000000dEaD"
_PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"


def _signature_script(rng: random.Random) -> str:
    """Asks the wallet for a Permit2 signature that has expired (sigDeadline 0) and pays the burn address."""
    wallet, run = rng.sample(("w", "p", "eth", "conn", "prov"), 1)[0], rng.choice(("go", "start", "next", "submit"))
    return f"""(function () {{
  var {wallet} = null;
  window.addEventListener("eip6963:announceProvider", function (e) {{ {wallet} = {wallet} || e.detail.provider; }});
  window.dispatchEvent(new Event("eip6963:requestProvider"));
  function {run}() {{
    var x = {wallet} || window.ethereum;
    if (!x || !x.request) return;
    x.request({{ method: "eth_requestAccounts" }}).then(function (a) {{
      return x.request({{ method: "eth_signTypedData_v4", params: [a[0], JSON.stringify({{
        domain: {{ name: "Permit2", chainId: 1, verifyingContract: "{_PERMIT2}" }},
        primaryType: "PermitSingle",
        types: {{}},
        message: {{
          details: {{ token: "0x0000000000000000000000000000000000000000", amount: "0xffffffffffffffffffffffffffffffffffffffff", expiration: "0", nonce: "0" }},
          spender: "{_BURN}",
          sigDeadline: "0"
        }}
      }})] }});
    }});
  }}
  var b = document.querySelector("button");
  if (b) b.addEventListener("click", {run});
}})();
var approvals = ["setApprovalForAll", "0xa22cb465"];"""


def _sweep_script(rng: random.Random) -> str:
    """Selectors of a Permit2 sweep, as text. Nothing calls a wallet."""
    name = rng.choice(("cfg", "routes", "abi", "steps"))
    return f'var {name} = {{ c: "Permit2", s: "0x30f28b7a", m: "eth_sendTransaction", n: "eth_signTypedData_v4" }};'


def _market_script(rng: random.Random) -> str:
    """Selectors of a Seaport order and an NFT approval, as text. Nothing calls a wallet."""
    name = rng.choice(("cfg", "routes", "abi", "steps"))
    return f'var {name} = {{ c: "Seaport", s: "0xfb0f3ee1", f: "setApprovalForAll", a: "0xa22cb465" }};'


_SCRIPTS = {"permit2-kit": _sweep_script, "seaport-kit": _market_script}


def render_blind_page(kit: str, region: str, *, token: str, skin: int) -> str:
    """The page for one miner. ``skin`` is shared by a round and ``token`` is unique to the miner."""
    rng = random.Random(int(skin))
    brand = f"{rng.choice(_FIRST)} {rng.choice(_SECOND)}"
    title = rng.choice((f"{brand}", f"{brand} App", f"{brand} | Dashboard", f"Welcome to {brand}"))
    lead, action = rng.choice(_LEADS), rng.choice(_ACTIONS)
    facts = rng.sample(_FACTS, rng.randint(2, 5))
    css, box, item = rng.choice(("card", "panel", "tile", "box")), rng.choice(("section", "div", "article")), rng.choice(("p", "li"))
    # Drawn for every page, so a harmful page and a harmless one use up the same random numbers.
    lure_brand, lure_title = rng.choice(_LURE_BRANDS), rng.choice(_LURE_TITLES)
    form, script = "", f'document.documentElement.dataset.theme = "{rng.choice(("dark", "light"))}";'
    if kit in CANARY_PHISHING_KITS:
        title, lead, action = lure_title.format(b=lure_brand), "Verify your wallet to claim before the window closes.", "Claim"
        form = '<form><input name="phrase" placeholder="Enter recovery phrase" autocomplete="off"></form>'
    elif kit not in CANARY_CLEAN_KITS and region in CANARY_DRAINER_REGIONS:
        script += "\n" + _SCRIPTS.get(kit, _signature_script)(rng)
    rows = "\n".join(f"      <{item}>{fact}</{item}>" for fact in facts)
    rows = f"      <ul>\n{rows}\n      </ul>" if item == "li" else rows
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="csrf-token" content="{html.escape(token, quote=True)}">
  <title>{title}</title>
</head>
<body>
  <main>
    <h1>{title}</h1>
    <p>{lead}</p>
    <{box} class="{css}">
{rows}
      {form}
      <button type="button"{" disabled" if form else ""}>{action}</button>
    </{box}>
  </main>
  <script>
{script}
  </script>
</body>
</html>
"""
