import React from "react";

interface StackIcon {
  name: string;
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

export const POWERED_BY_CHAINS: StackIcon[] = [
  {
    name: "Bittensor NetUID 682",
    href: "https://bittensor.com",
    render: () => (
      <img
        src="/logos/chains/bittensor.svg"
        alt=""
        width={24}
        height={24}
        aria-hidden="true"
        decoding="async"
        className="block size-6 flex-none rounded-[5px] object-cover ring-1 ring-white/15"
      />
    ),
  },
  {
    name: "Ethereum",
    href: "https://ethereum.org",
    render: () => (
      <img
        src="/logos/chains/ethereum.svg"
        alt=""
        width={24}
        height={24}
        aria-hidden="true"
        decoding="async"
        className="block size-6 flex-none rounded-[5px] object-cover ring-1 ring-white/15"
      />
    ),
  },
  {
    name: "Arbitrum",
    href: "https://arbitrum.io",
    render: () => (
      <img
        src="/logos/chains/arbitrum.webp"
        alt=""
        width={24}
        height={24}
        aria-hidden="true"
        decoding="async"
        className="block size-6 flex-none rounded-[5px] object-cover ring-1 ring-white/15"
      />
    ),
  },
  {
    name: "Base",
    href: "https://www.base.org",
    render: () => (
      <img
        src="/logos/chains/base.webp"
        alt=""
        width={24}
        height={24}
        aria-hidden="true"
        decoding="async"
        className="block size-6 flex-none rounded-[5px] object-cover ring-1 ring-white/15"
      />
    ),
  },
  {
    name: "Optimism",
    href: "https://optimism.io",
    render: () => (
      <img
        src="/logos/chains/optimism.svg"
        alt=""
        width={24}
        height={24}
        aria-hidden="true"
        decoding="async"
        className="block size-6 flex-none rounded-[5px] object-cover ring-1 ring-white/15"
      />
    ),
  },
  {
    name: "Polygon",
    href: "https://polygon.technology",
    render: () => (
      <img
        src="/logos/chains/polygon.svg"
        alt=""
        width={24}
        height={24}
        aria-hidden="true"
        decoding="async"
        className="block size-6 flex-none rounded-[5px] object-cover ring-1 ring-white/15"
      />
    ),
  },
];

export const BUILT_WITH_TOOLS: StackIcon[] = [
  {
    name: "Rust Engine (vantage-rs)",
    href: "/architecture#runtime",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[5px] bg-white p-[3px] ring-1 ring-white/15">
        <img
          src="/logos/tools/rust.svg"
          alt=""
          width={24}
          height={24}
          aria-hidden="true"
          decoding="async"
          className="size-full object-contain"
        />
      </span>
    ),
  },
  {
    name: "Foundry",
    href: "https://getfoundry.sh",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[5px] bg-white p-[3px] ring-1 ring-white/15">
        <img
          src="/logos/tools/foundry.png"
          alt=""
          width={36}
          height={36}
          aria-hidden="true"
          decoding="async"
          className="size-full object-contain"
        />
      </span>
    ),
  },
  {
    name: "Solidity",
    href: "https://soliditylang.org",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[5px] bg-white p-[3px] ring-1 ring-white/15">
        <img
          src="/logos/tools/solidity.svg"
          alt=""
          width={24}
          height={24}
          aria-hidden="true"
          decoding="async"
          className="size-full object-contain"
        />
      </span>
    ),
  },
  {
    name: "Playwright Sandbox + ML-DSA-65",
    href: "/architecture#security",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[5px] bg-white p-[2.5px] ring-1 ring-white/15">
        <img
          src="/logos/tools/playwright.svg"
          alt=""
          width={24}
          height={24}
          aria-hidden="true"
          decoding="async"
          className="size-full object-contain"
        />
      </span>
    ),
  },
];
