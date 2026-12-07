import React from "react";

interface StackIcon {
  name: string;
  href: string;
  render: () => React.ReactNode;
}

export const POWERED_BY_CHAINS: StackIcon[] = [
  {
    name: "Bittensor NetUID 682",
    href: "https://bittensor.com",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[4px] bg-[#141416] ring-1 ring-white/15">
        <svg viewBox="0 0 24 24" className="size-4 text-white" fill="currentColor" aria-hidden="true">
          <path d="M5.5 6.5h13v2.4h-5.3v8.6h-2.4V8.9H5.5V6.5z" />
          <circle cx="17.2" cy="15.8" r="2.1" fill="#FF451A" />
        </svg>
      </span>
    ),
  },
  {
    name: "Ethereum",
    href: "https://ethereum.org",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[4px] bg-[#1c233b] ring-1 ring-white/15">
        <svg viewBox="0 0 24 24" className="size-4" fill="none" aria-hidden="true">
          <path d="M12 3L6.5 12.2L12 15.4L17.5 12.2L12 3Z" fill="#93C5FD" />
          <path d="M12 16.6L6.5 13.4L12 21L17.5 13.4L12 16.6Z" fill="#60A5FA" />
        </svg>
      </span>
    ),
  },
  {
    name: "Arbitrum",
    href: "https://arbitrum.io",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[4px] bg-[#162742] ring-1 ring-white/15">
        <svg viewBox="0 0 24 24" className="size-4" fill="none" aria-hidden="true">
          <path d="M12 3.5L19 7.5V16.5L12 20.5L5 16.5V7.5L12 3.5Z" stroke="#93C5FD" strokeWidth="1.8" />
          <path d="M9.5 16L12 8.5L14.5 16" stroke="#FFFFFF" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </span>
    ),
  },
  {
    name: "Base",
    href: "https://www.base.org",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[4px] bg-[#0052FF] ring-1 ring-white/15">
        <span className="size-2.5 rounded-full border-2 border-white" />
      </span>
    ),
  },
  {
    name: "Optimism",
    href: "https://optimism.io",
    render: () => (
      <span aria-hidden="true" className="grid size-6 place-items-center rounded-[4px] bg-[#D4031B] ring-1 ring-white/15">
        <svg viewBox="0 0 24 24" className="size-4 text-white" fill="currentColor" aria-hidden="true">
          <path d="M8.1 16.4c-2.6 0-4.3-1.8-4.3-4.4s1.7-4.4 4.3-4.4 4.3 1.8 4.3 4.4-1.7 4.4-4.3 4.4zm0-2c1.2 0 2-.9 2-2.4s-.8-2.4-2-2.4-2 .9-2 2.4.8 2.4 2 2.4zm5.7 1.8V7.8h3.5c1.9 0 3.1 1.1 3.1 2.8s-1.2 2.8-3.1 2.8h-1.3v2.8h-2.2zm2.2-4.7h1.1c.7 0 1.2-.4 1.2-1s-.5-1-1.2-1H16v2z" />
        </svg>
      </span>
    ),
  },
  {
    name: "Polygon",
    href: "https://polygon.technology",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[4px] bg-[#1f1635] ring-1 ring-white/15">
        <svg viewBox="0 0 24 24" className="size-4" fill="none" aria-hidden="true">
          <path d="M15.8 9.2L12.5 7.3L9.2 9.2V13L12.5 14.9L15.8 13V9.2Z" stroke="#C4B5FD" strokeWidth="1.8" />
          <path d="M8.2 14.8L11.5 16.7L14.8 14.8" stroke="#A78BFA" strokeWidth="1.8" strokeLinecap="round" />
        </svg>
      </span>
    ),
  },
];

export const BUILT_WITH_TOOLS: StackIcon[] = [
  {
    name: "Rust Engine (vantage-rs)",
    href: "/architecture#runtime",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[5px] bg-white p-[3px] ring-1 ring-white/15">
        <svg viewBox="0 0 24 24" className="size-full text-[#141416]" fill="none" stroke="currentColor" strokeWidth="2.1" aria-hidden="true">
          <circle cx="12" cy="12" r="6.5" strokeDasharray="3 1.5" />
          <path d="M9.5 15V9h3.2a2 2 0 0 1 0 4H9.5M12.5 13l2 2" strokeLinecap="round" strokeLinejoin="round" strokeDasharray="none" />
        </svg>
      </span>
    ),
  },
  {
    name: "Foundry",
    href: "https://getfoundry.sh",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[5px] bg-white p-[3px] ring-1 ring-white/15">
        <svg viewBox="0 0 24 24" className="size-full text-[#141416]" fill="currentColor" aria-hidden="true">
          <path d="M4 9h16l-2.2 4.5H15v4.5H9v-4.5H6.2L4 9zm3 11h10v-1.5H7V20zM6.5 6.5L12 3l5.5 3.5H6.5z" />
        </svg>
      </span>
    ),
  },
  {
    name: "Solidity",
    href: "https://soliditylang.org",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[5px] bg-white p-[3px] ring-1 ring-white/15">
        <svg viewBox="0 0 24 24" className="size-full text-[#27272a]" fill="currentColor" aria-hidden="true">
          <path d="M4.409 6.608L7.981.255l3.572 6.353H4.409zM8.411 0l3.569 6.348L15.552 0H8.411zm4.036 17.392l3.572 6.354 3.575-6.354h-7.147zm-.608-10.284h-7.43l3.715 6.607h7.43l-3.715-6.607zM12.592 24l3.569-6.348L19.733 24h-7.141z" />
        </svg>
      </span>
    ),
  },
  {
    name: "Playwright Sandbox + ML-DSA-65",
    href: "/architecture#security",
    render: () => (
      <span className="grid size-6 place-items-center rounded-[5px] bg-white p-[3px] ring-1 ring-white/15">
        <svg viewBox="0 0 24 24" className="size-full text-[#141416]" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M12 3l7 3v5c0 4.8-3 8.8-7 10-4-1.2-7-5.2-7-10V6l7-3z" />
          <path d="M9.5 12l1.8 1.8L15 10" />
        </svg>
      </span>
    ),
  },
];
