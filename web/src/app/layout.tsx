import type { Metadata } from "next";
import React from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "Vantage | Geo-Vantage Threat & Anti-Cloaking Intelligence",
  description:
    "See what scanners miss. Stop geo-cloaked drainers. Bittensor Track 1 prototype for multi-vantage Web3 phishing and Permit2 drainer verification.",
};

const OFFLINE_SAFE_FONT_VARS = {
  "--font-instrument-serif":
    '"Instrument Serif", "Iowan Old Style", "Palatino Linotype", Palatino, Georgia, Cambria, "Times New Roman", Times, serif',
  "--font-plus-jakarta":
    '"Plus Jakarta Sans", Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif',
  "--font-jetbrains-mono":
    '"JetBrains Mono", "Cascadia Mono", "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace',
} as React.CSSProperties;

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" style={OFFLINE_SAFE_FONT_VARS}>
      <body className="min-h-screen bg-[#FAF7F2] font-sans text-[#111113] antialiased">
        {children}
      </body>
    </html>
  );
}
