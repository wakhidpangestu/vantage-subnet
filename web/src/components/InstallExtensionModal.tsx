"use client";

import React, { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import Link from "next/link";
import {
  SfCheckIcon,
  SfCopyIcon,
  SfDownloadIcon,
  SfExternalLinkIcon,
  SfXIcon,
} from "@/components/AppleIcons";

interface InstallExtensionModalProps {
  open: boolean;
  onClose: () => void;
}

const CHROME_EXT_URL = "chrome://extensions";

export function InstallExtensionModal({ open, onClose }: InstallExtensionModalProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1800);
    return () => window.clearTimeout(timer);
  }, [copied]);

  if (!open || typeof document === "undefined") return null;

  async function handleCopyUrl() {
    try {
      await navigator.clipboard.writeText(CHROME_EXT_URL);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="install-ext-title"
      className="fixed inset-0 z-[90] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="relative w-full max-w-[440px] rounded-[20px] border border-white/[.12] bg-[#101013]/95 p-5 text-fg shadow-[0_24px_80px_rgba(0,0,0,0.85),inset_0_1px_0_rgba(255,255,255,0.08)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <span className="grid size-9 shrink-0 place-items-center rounded-[10px] border border-white/[.10] bg-white/[.05]">
              <img
                src="/logos/tools/chrome.svg"
                alt=""
                width={20}
                height={20}
                aria-hidden="true"
                className="size-5"
              />
            </span>
            <div>
              <div className="flex items-center gap-2">
                <h2 id="install-ext-title" className="text-[15px] font-medium tracking-[-0.01em] text-fg">
                  Install Vantage Guard
                </h2>
                <span className="rounded-full border border-white/[.12] bg-white/[.05] px-2 py-0.5 font-mono text-[10px] text-muted">
                  MV3
                </span>
              </div>
              <p className="mt-0.5 text-[12.5px] text-muted">
                Multi-wallet EVM &amp; Solana pre-click RPC guard for Chrome, Brave, and Edge.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close install extension dialog"
            className="grid size-7 shrink-0 place-items-center rounded-full text-muted transition-colors hover:bg-white/[.08] hover:text-fg"
          >
            <SfXIcon className="size-4" aria-hidden="true" />
          </button>
        </div>

        <div className="mt-3 flex flex-wrap gap-1.5 font-mono text-[10.5px] text-white/75">
          {[
            "EIP-6963 + Solana",
            "8 Regions",
            "Health Pill",
            "Advisory Fail-Open",
            "Strict Toggle",
            "Guard History",
          ].map((tag) => (
            <span
              key={tag}
              className="rounded-full border border-white/[.09] bg-white/[.04] px-2 py-0.5"
            >
              {tag}
            </span>
          ))}
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <a
            href="/vantage-guard-mv3.zip"
            download="vantage-guard-mv3.zip"
            className="hdr-pill hdr-pill-orange flex-1 justify-center font-medium no-underline"
          >
            <SfDownloadIcon className="size-3.5 shrink-0" aria-hidden="true" />
            <span>Download MV3 .zip</span>
          </a>
          <Link
            href="/docs#chrome-mv3-rpc-guard"
            onClick={onClose}
            className="hdr-pill justify-center no-underline"
          >
            <span>MV3 docs</span>
            <SfExternalLinkIcon className="size-3 shrink-0 text-dim" aria-hidden="true" />
          </Link>
        </div>

        <ol className="mt-4 space-y-2.5 rounded-[14px] border border-white/[.08] bg-white/[.02] p-3.5 text-[12.5px] leading-relaxed text-white/75">
          <li className="flex items-start gap-2.5">
            <span className="mt-0.5 grid size-4 shrink-0 place-items-center rounded-full bg-white/[.08] font-mono text-[10px] text-fg">
              1
            </span>
            <span>
              Unzip <code className="rounded bg-white/[.07] px-1.5 py-0.5 text-[11.5px] text-fg">vantage-guard-mv3.zip</code> to a local folder.
            </span>
          </li>
          <li className="flex items-start gap-2.5">
            <span className="mt-0.5 grid size-4 shrink-0 place-items-center rounded-full bg-white/[.08] font-mono text-[10px] text-fg">
              2
            </span>
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
              <span>Open</span>
              <code className="rounded bg-white/[.07] px-1.5 py-0.5 text-[11.5px] text-fg">
                {CHROME_EXT_URL}
              </code>
              <button
                type="button"
                onClick={handleCopyUrl}
                className="inline-flex items-center gap-1 rounded-full border border-white/[.10] bg-white/[.05] px-2 py-0.5 text-[11px] text-white/80 transition-colors hover:bg-white/[.10] hover:text-fg"
              >
                {copied ? (
                  <>
                    <SfCheckIcon className="size-3 text-emerald-400" aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <SfCopyIcon className="size-3" aria-hidden="true" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
          </li>
          <li className="flex items-start gap-2.5">
            <span className="mt-0.5 grid size-4 shrink-0 place-items-center rounded-full bg-white/[.08] font-mono text-[10px] text-fg">
              3
            </span>
            <span>
              Enable <strong className="font-medium text-fg">Developer mode</strong>, click{" "}
              <strong className="font-medium text-fg">Load unpacked</strong>, and select the extracted folder.
            </span>
          </li>
          <li className="flex items-start gap-2.5">
            <span className="mt-0.5 grid size-4 shrink-0 place-items-center rounded-full bg-white/[.08] font-mono text-[10px] text-fg">
              4
            </span>
            <span>
              Click the <strong className="font-medium text-fg">Vantage Guard</strong> icon: it defaults to{" "}
              <code className="rounded bg-white/[.07] px-1 py-0.5 text-[11px] text-fg">http://127.0.0.1:8080</code>{" "}
              with advisory fail-open (or set your deployed HTTPS gateway URL), add optional{" "}
              <code className="rounded bg-white/[.07] px-1 py-0.5 text-[11px] text-fg">X-API-Key</code> (HTTPS/loopback only), pick one of 8 regions, and optionally enable{" "}
              <strong className="font-medium text-fg">Strict Fail-Closed</strong>.
            </span>
          </li>
        </ol>
      </div>
    </div>,
    document.body,
  );
}
