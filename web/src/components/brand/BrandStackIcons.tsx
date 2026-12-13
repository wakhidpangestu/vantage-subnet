import React from "react";
import { FINNEY_EXPLORER_URL } from "@/lib/testnet-telemetry.mjs";

export interface StackIcon {
  name: string;
  shortLabel: string;
  roleTooltip: string;
  href: string;
  render: () => React.ReactNode;
}

export function BittensorTauMark({ className = "size-4" }: { className?: string }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 21 23"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <path
        fill="currentColor"
        d="M12.53 17.783v-9.08a4.144 4.144 0 0 0-4.14-4.117v14.511a3.8 3.8 0 0 0 3.96 3.841 4.28 4.28 0 0 0 2.816-.816c-2.39-.253-2.635-1.693-2.635-4.339"
      />
      <path
        fill="currentColor"
        d="M3.775.787A3.8 3.8 0 0 0 0 4.587h16.893a3.8 3.8 0 0 0 3.775-3.8z"
      />
    </svg>
  );
}

export function SolidityMark({ className = "size-7" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={className} fill="currentColor" aria-hidden="true">
      <path d="M4.409 6.608L7.981.255l3.572 6.353H4.409zM8.411 0l3.569 6.348L15.552 0H8.411zm4.036 17.392l3.572 6.354 3.575-6.354h-7.147zm-.608-10.284h-7.43l3.715 6.605 3.715-6.605zm.428-.25h7.428L15.982.255l-3.715 6.603zM15.589 24l-3.569-6.349L8.448 24h7.141zm-3.856-6.858H4.306l3.712 6.603 3.715-6.603zm.428-.25h7.433l-3.718-6.605-3.715 6.605z" />
    </svg>
  );
}

function PythonOfficialMark({ className = "size-4" }: { className?: string }) {
  return (
    <svg viewBox="0 0 110 110" className={className} aria-hidden="true">
      <path
        fill="#3776AB"
        d="M53.8 4.1c-25.5 0-23.9 11-23.9 11v11.4h24.4v3.4H20.3S4.1 28.1 4.1 53.7c0 25.5 14.1 24.6 14.1 24.6h8.4V66.5s-.5-14.1 13.9-14.1h23.9s13.4.2 13.4-13V17.3s2-13.2-24-13.2zm-13.3 7.6c2.4 0 4.4 2 4.4 4.4s-2 4.4-4.4 4.4-4.4-2-4.4-4.4 2-4.4 4.4-4.4z"
      />
      <path
        fill="#FFD43B"
        d="M55.5 105.9c25.5 0 23.9-11 23.9-11V83.5H55v-3.4h34s16.2 1.8 16.2-23.8c0-25.5-14.1-24.6-14.1-24.6h-8.4v11.8s.5 14.1-13.9 14.1H44.9s-13.4-.2-13.4 13v22.1s-2 13.2 24 13.2zm13.3-7.6c-2.4 0-4.4-2-4.4-4.4s2-4.4 4.4-4.4 4.4 2 4.4 4.4-2 4.4-4.4 4.4z"
      />
    </svg>
  );
}

function NextJsOfficialMark({ className = "size-4" }: { className?: string }) {
  return (
    <svg viewBox="0 0 180 180" className={className} fill="none" aria-hidden="true">
      <mask id="nextjs_mask" maskUnits="userSpaceOnUse" x="0" y="0" width="180" height="180">
        <circle cx="90" cy="90" r="90" fill="#fff" />
      </mask>
      <g mask="url(#nextjs_mask)">
        <circle cx="90" cy="90" r="87" fill="#000" stroke="#fff" strokeWidth="6" />
        <path
          d="M149.508 157.52L69.142 54H54v71.97h12.114V69.384l73.885 95.461a90.304 90.304 0 0 0 9.509-7.325z"
          fill="url(#nextjs_grad0)"
        />
        <rect x="115" y="54" width="12" height="72" fill="url(#nextjs_grad1)" />
      </g>
      <defs>
        <linearGradient id="nextjs_grad0" x1="109" y1="116.5" x2="144.5" y2="160.5" gradientUnits="userSpaceOnUse">
          <stop stopColor="#fff" />
          <stop offset="1" stopColor="#fff" stopOpacity="0" />
        </linearGradient>
        <linearGradient id="nextjs_grad1" x1="121" y1="54" x2="120.799" y2="106.875" gradientUnits="userSpaceOnUse">
          <stop stopColor="#fff" />
          <stop offset="1" stopColor="#fff" stopOpacity="0" />
        </linearGradient>
      </defs>
    </svg>
  );
}

function SolanaOfficialMark({ className = "size-[18px]" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={className} fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="vantage-sol-grad" x1="2" y1="20" x2="22" y2="4" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#9945FF" />
          <stop offset="50%" stopColor="#19FB9B" />
          <stop offset="100%" stopColor="#00FFA3" />
        </linearGradient>
      </defs>
      <rect width="24" height="24" rx="5" fill="#0B0B0D" />
      <path
        d="M6.4 15.8a.6.6 0 0 1 .42-.17h11.35a.3.3 0 0 1 .21.51l-1.98 1.98a.6.6 0 0 1-.42.18H4.63a.3.3 0 0 1-.21-.51l1.98-1.99Z"
        fill="url(#vantage-sol-grad)"
      />
      <path
        d="M6.4 5.88a.6.6 0 0 1 .42-.18h11.35a.3.3 0 0 1 .21.51L16.4 8.2a.6.6 0 0 1-.42.17H4.63a.3.3 0 0 1-.21-.51L6.4 5.88Z"
        fill="url(#vantage-sol-grad)"
      />
      <path
        d="M16.4 10.8a.6.6 0 0 0-.42-.17H4.63a.3.3 0 0 0-.21.51l1.98 1.99a.6.6 0 0 0 .42.17h11.35a.3.3 0 0 0 .21-.51l-1.98-1.99Z"
        fill="url(#vantage-sol-grad)"
      />
    </svg>
  );
}

export const POWERED_BY_CHAINS: StackIcon[] = [
  {
    name: "Bittensor NetUID 682",
    shortLabel: "Bittensor",
    roleTooltip: "Polkadot.js Finney Explorer · NetUID 682",
    href: FINNEY_EXPLORER_URL,
    render: () => (
      <img
        src="/logos/chains/bittensor.svg"
        alt=""
        width={18}
        height={18}
        aria-hidden="true"
        decoding="async"
        className="block size-[18px] flex-none rounded-[4px] object-cover"
      />
    ),
  },
  {
    name: "Ethereum",
    shortLabel: "Ethereum",
    roleTooltip: "EIP-712 / Permit2 / Seaport / ERC-20 Guard",
    href: "https://ethereum.org",
    render: () => (
      <img
        src="/logos/chains/ethereum.svg"
        alt=""
        width={18}
        height={18}
        aria-hidden="true"
        decoding="async"
        className="block size-[18px] flex-none rounded-[4px] object-cover"
      />
    ),
  },
  {
    name: "Solana",
    shortLabel: "Solana",
    roleTooltip: "LiteSVM 0.18.4 SPL Token & signAllTransactions Guard",
    href: "https://solana.com",
    render: () => <SolanaOfficialMark className="block size-[18px] flex-none rounded-[4px]" />,
  },
  {
    name: "Arbitrum",
    shortLabel: "Arbitrum",
    roleTooltip: "Arbitrum One Permit2 & Calldata Guard",
    href: "https://arbitrum.io",
    render: () => (
      <img
        src="/logos/chains/arbitrum.webp"
        alt=""
        width={18}
        height={18}
        aria-hidden="true"
        decoding="async"
        className="block size-[18px] flex-none rounded-[4px] object-cover"
      />
    ),
  },
  {
    name: "Base",
    shortLabel: "Base",
    roleTooltip: "Base L2 EIP-6963 & Token Approval Guard",
    href: "https://www.base.org",
    render: () => (
      <img
        src="/logos/chains/base.svg"
        alt=""
        width={18}
        height={18}
        aria-hidden="true"
        decoding="async"
        className="block size-[18px] flex-none rounded-[4px] object-cover"
      />
    ),
  },
  {
    name: "Optimism",
    shortLabel: "Optimism",
    roleTooltip: "OP Mainnet Pre-Sign Firewall",
    href: "https://optimism.io",
    render: () => (
      <img
        src="/logos/chains/optimism.svg"
        alt=""
        width={18}
        height={18}
        aria-hidden="true"
        decoding="async"
        className="block size-[18px] flex-none rounded-[4px] object-cover"
      />
    ),
  },
  {
    name: "Polygon",
    shortLabel: "Polygon",
    roleTooltip: "Polygon PoS Pre-Sign Firewall",
    href: "https://polygon.technology",
    render: () => (
      <img
        src="/logos/chains/polygon.svg"
        alt=""
        width={18}
        height={18}
        aria-hidden="true"
        decoding="async"
        className="block size-[18px] flex-none rounded-[4px] object-cover"
      />
    ),
  },
];

export const BUILT_WITH_TOOLS: StackIcon[] = [
  {
    name: "Rust Engine (vantage-rs)",
    shortLabel: "Rust",
    roleTooltip: "revm 43.0.3 · LiteSVM 0.18.4 · rquickjs 0.15 (2 MiB) · tract-onnx 0.23",
    href: "/docs#runtime",
    render: () => (
      <span className="grid size-[18px] place-items-center rounded-[4px] bg-white p-[2px]">
        <img
          src="/logos/tools/rust.svg"
          alt=""
          width={14}
          height={14}
          aria-hidden="true"
          decoding="async"
          className="size-full object-contain"
        />
      </span>
    ),
  },
  {
    name: "Python Bittensor v11.3.11",
    shortLabel: "Python",
    roleTooltip: "Thin Bittensor v11.3.11 SDK + CGNAT bridge",
    href: "/docs#pipeline",
    render: () => (
      <span className="grid size-[18px] place-items-center rounded-[4px] bg-white p-[2px]">
        <PythonOfficialMark className="size-full" />
      </span>
    ),
  },
  {
    name: "Solidity 0.8.24",
    shortLabel: "Solidity",
    roleTooltip: "VantageThreatRegistry v3 (Chain 945)",
    href: "/docs#math-registry",
    render: () => (
      <span className="grid size-[18px] place-items-center rounded-[4px] bg-white p-[2px]">
        <img
          src="/logos/tools/solidity.svg"
          alt=""
          width={14}
          height={14}
          aria-hidden="true"
          decoding="async"
          className="size-full object-contain"
        />
      </span>
    ),
  },
  {
    name: "Foundry (77/77)",
    shortLabel: "Foundry",
    roleTooltip: "77/77 zero-skip Solidity unit, fuzz & invariant tests",
    href: "/docs#math-registry",
    render: () => (
      <span className="grid size-[18px] place-items-center rounded-[4px] bg-white p-[2px]">
        <img
          src="/logos/tools/foundry.png"
          alt=""
          width={14}
          height={14}
          aria-hidden="true"
          decoding="async"
          className="size-full object-contain"
        />
      </span>
    ),
  },
  {
    name: "Next.js 16",
    shortLabel: "Next.js",
    roleTooltip: "Next.js 16 + React 19 Workbench & API Proxy",
    href: "/workbench?tab=inspector",
    render: () => (
      <span className="grid size-[18px] place-items-center rounded-[4px] bg-white p-[1px]">
        <NextJsOfficialMark className="size-full" />
      </span>
    ),
  },
  {
    name: "Playwright + vantage-tlsn",
    shortLabel: "Playwright",
    roleTooltip: "Playwright BrowserPool (Lightpanda CDP-compatible) + vantage-tlsn (tlsn 0.1.0-beta.1)",
    href: "/docs#probing",
    render: () => (
      <span className="grid size-[18px] place-items-center rounded-[4px] bg-white p-[2px]">
        <img
          src="/logos/tools/playwright.svg"
          alt=""
          width={14}
          height={14}
          aria-hidden="true"
          decoding="async"
          className="size-full object-contain"
        />
      </span>
    ),
  },
];
