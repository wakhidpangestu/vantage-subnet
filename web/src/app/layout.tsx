import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Vantage | Decentralized Geo-Vantage Threat & Anti-Cloaking Subnet",
  description:
    "See what scanners miss. Stop geo-cloaked drainers. Bittensor Track 1 subnet for multi-vantage Web3 phishing and Permit2 drainer verification.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link
          rel="stylesheet"
          href="https://fonts.googleapis.com/css2?family=Instrument+Serif:ital@0;1&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap"
        />
      </head>
      <body className="min-h-screen bg-[#FAF7F2] text-[#111113] antialiased">
        {children}
      </body>
    </html>
  );
}
