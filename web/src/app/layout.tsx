import type { Metadata, Viewport } from "next";
import React from "react";
import { Geist_Mono, Outfit, Space_Grotesk } from "next/font/google";
import { SmoothScroll } from "@/components/motion/SmoothScroll";
import "./globals.css";

const outfit = Outfit({
  subsets: ["latin"],
  weight: ["300", "400", "500", "600"],
  variable: "--font-outfit",
  display: "swap",
});

const geistMono = Geist_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-geist-mono",
  display: "swap",
});

const spaceGrotesk = Space_Grotesk({
  subsets: ["latin"],
  weight: ["700"],
  variable: "--font-space-grotesk",
  display: "swap",
});

export const metadata: Metadata = {
  title: "vantage: Bittensor Decentralized Pre-Click Early-Warning & Threat Feed",
  description:
    "Decentralized pre-click phishing early-warning and threat feed on Bittensor NetUID 682. Closes the 89.6% blocklist blind spot across 466,487 domains and catches geo-cloaked drainers before a wallet signs.",
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  // Exposes env(safe-area-inset-*), which the mobile dock needs to clear the home gesture bar.
  viewportFit: "cover",
  themeColor: "#0e0e10",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      data-scroll-behavior="smooth"
      className={`dark h-full antialiased ${outfit.variable} ${geistMono.variable} ${spaceGrotesk.variable}`}
      suppressHydrationWarning
    >
      <body className="min-h-full bg-transparent font-sans text-fg antialiased">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-[100] focus:rounded-chip focus:bg-primary focus:px-3.5 focus:py-2 focus:text-[13px] focus:font-medium focus:text-primary-fg"
        >
          Skip to content
        </a>
        <SmoothScroll>{children}</SmoothScroll>
      </body>
    </html>
  );
}
