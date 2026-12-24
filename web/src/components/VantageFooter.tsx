"use client";

import React, { useCallback, useRef } from "react";
import Link from "next/link";
import { VantageLogo, VantageMark } from "@/components/brand/VantageLogo";
import { MOTION_MQ, useStage } from "@/components/motion/SmoothScroll";

interface VantageFooterProps {
  engineLabel: string;
  showCta?: boolean;
  ctaHeading?: string;
  ctaDescription?: string;
  primaryCtaLabel?: string;
  primaryCtaHref?: string;
  secondaryCtaLabel?: string;
  secondaryCtaHref?: string;
}

function FooterColumns({ engineLabel }: { engineLabel: string }) {
  return (
    <div className="mx-auto max-w-[1240px] px-4 md:px-6">
      <div className="grid grid-cols-2 gap-x-6 gap-y-8 py-9 md:grid-cols-[minmax(0,1.8fr)_minmax(0,1fr)_minmax(0,1fr)] md:gap-10 md:py-12">
        <div className="col-span-2 md:col-span-1">
          <Link href="/" className="inline-flex items-center no-underline">
            <VantageLogo size={24} />
          </Link>
          <p className="mt-4 max-w-[300px] text-[13px] leading-relaxed text-dim">
            Decentralized geo-cloaking detection and pre-click RPC guard on Bittensor NetUID 682.
            Defensive by design.
          </p>
        </div>

        <div>
          <p className="text-[13px] font-medium text-text">Product</p>
          <ul className="mt-3.5 space-y-2.5 text-[13px] text-dim">
            <li>
              <Link href="/workbench?tab=inspector" className="no-underline transition-colors hover:text-fg">
                Cloaking Inspector
              </Link>
            </li>
            <li>
              <Link href="/workbench?tab=telemetry" className="no-underline transition-colors hover:text-fg">
                Telemetry &amp; Globe
              </Link>
            </li>
            <li>
              <Link href="/workbench?tab=simulator" className="no-underline transition-colors hover:text-fg">
                Yuma CRv3 Simulator
              </Link>
            </li>
            <li>
              <Link href="/workbench?tab=guard" className="no-underline transition-colors hover:text-fg">
                Pre-Click RPC Guard
              </Link>
            </li>
            <li>
              <Link href="/verify" className="no-underline transition-colors hover:text-fg">
                Check the Payouts
              </Link>
            </li>
          </ul>
        </div>

        <div>
          <p className="text-[13px] font-medium text-text">Project</p>
          <ul className="mt-3.5 space-y-2.5 text-[13px] text-dim">
            <li>
              <a
                href="https://github.com/wakhidpangestu/vantage-subnet"
                target="_blank"
                rel="noopener noreferrer"
                className="no-underline transition-colors hover:text-fg"
              >
                GitHub
              </a>
            </li>
            <li>
              <Link href="/docs" className="no-underline transition-colors hover:text-fg">
                Docs
              </Link>
            </li>
            <li>
              <a
                href="https://github.com/wakhidpangestu/vantage-subnet/issues"
                target="_blank"
                rel="noopener noreferrer"
                className="no-underline transition-colors hover:text-fg"
              >
                Issues
              </a>
            </li>
            <li>
              <Link href="/docs#security" className="no-underline transition-colors hover:text-fg">
                NetUID 682 Proofs
              </Link>
            </li>
            <li>
              <Link href="/#faq" className="no-underline transition-colors hover:text-fg">
                FAQ
              </Link>
            </li>
          </ul>
        </div>
      </div>

      <div className="flex flex-col gap-2 border-t border-white/[.06] pt-5 pb-[calc(6.5rem+env(safe-area-inset-bottom))] text-[12px] text-dim sm:flex-row sm:items-center sm:justify-between md:pb-8">
        <span className="shrink-0">© 2026 vantage</span>
        <span className="min-w-0 break-words font-mono leading-relaxed sm:text-right">
          {engineLabel} · vantage-tlsn (2PC-TLS) + PBQC RTT · NetUID 682
        </span>
      </div>
    </div>
  );
}

export function VantageFooter({
  engineLabel,
  showCta = true,
  ctaHeading = "Open the live workbench.",
  ctaDescription = "Everything on this page runs on it. Probe cloaked origins across residential edges and enforce -32000 pre-sign blocks.",
  primaryCtaLabel = "Open Workbench",
  primaryCtaHref = "/workbench?tab=inspector",
  secondaryCtaLabel = "View on GitHub",
  secondaryCtaHref = "https://github.com/wakhidpangestu/vantage-subnet",
}: VantageFooterProps) {
  const finaleRef = useRef<HTMLElement | null>(null);
  const isSecondaryExternal = secondaryCtaHref.startsWith("http");

  const setupFinale = useCallback((el: HTMLElement, g: typeof import("gsap").default) => {
    const q = g.utils.selector(el);
    g.timeline({
      defaults: { ease: "none" },
      scrollTrigger: {
        trigger: el,
        start: "top bottom",
        end: "bottom bottom",
        scrub: 0.5,
      },
    })
      .fromTo(
        q("[data-lp=city] svg"),
        { yPercent: 18 },
        { yPercent: 0, ease: "power1.out", duration: 0.85 },
        0,
      )
      .fromTo(q("[data-lp=haze]"), { yPercent: 70 }, { yPercent: 5 }, 0)
      .fromTo(q(".lp-haze-grid"), { backgroundPositionY: "0px" }, { backgroundPositionY: "-320px" }, 0)
      .fromTo(
        q("[data-lp=finale-body]"),
        { y: 36, autoAlpha: 0 },
        { y: 0, autoAlpha: 1, ease: "power2.out", duration: 0.6 },
        0,
      );
  }, []);

  useStage(finaleRef, setupFinale, MOTION_MQ);

  if (!showCta) {
    return (
      <footer className="border-t border-white/[.07] bg-[#09090b]">
        <FooterColumns engineLabel={engineLabel} />
      </footer>
    );
  }

  return (
    <section ref={finaleRef} data-tone="finale" className="relative overflow-hidden">
      <div aria-hidden="true" data-lp="haze" className="lp-haze bottom-0">
        <div className="lp-haze-grid" />
        <div data-lp-bg="" className="lp-haze-mist" />
      </div>

      <div className="relative">
        <div className="relative z-10">
          <div className="relative mx-auto max-w-[1240px] px-4 pt-14 pb-2 md:px-6 md:pt-20 md:pb-0">
            <div aria-hidden="true" className="pointer-events-none absolute inset-x-0 top-[46%] hidden md:block">
              <span className="absolute left-0 h-px w-[18%] bg-gradient-to-r from-transparent to-white/20" />
              <span className="absolute left-[18%] -mt-[4px] -ml-[4px] text-[10px] leading-none text-white/50">
                +
              </span>
              <span className="absolute right-0 h-px w-[18%] bg-gradient-to-l from-transparent to-white/20" />
              <span className="absolute right-[18%] -mt-[4px] -mr-[4px] text-[10px] leading-none text-white/50">
                +
              </span>
            </div>

            <div data-lp="finale-body" className="relative text-center">
              <div>
                <div className="lp-breathe relative mx-auto mb-8 inline-grid size-12 place-items-center">
                  <VantageMark size={48} className="text-white" />
                </div>
                <h2 className="relative text-[clamp(36px,5.6vw,72px)] leading-[1.02] font-light tracking-[-0.035em] text-fg">
                  {ctaHeading}
                </h2>
                <p className="relative mx-auto mt-5 max-w-[460px] text-[16px] leading-relaxed text-muted">
                  {ctaDescription}
                </p>
                <div className="relative mt-9 flex flex-wrap items-center justify-center gap-3">
                  <Link
                    href={primaryCtaHref}
                    className="rounded-full bg-primary px-5 py-2.5 text-[14px] font-medium text-primary-fg no-underline transition-colors hover:bg-white"
                  >
                    {primaryCtaLabel}
                  </Link>
                  {secondaryCtaLabel && secondaryCtaHref &&
                    (isSecondaryExternal ? (
                      <a
                        href={secondaryCtaHref}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-2 rounded-full border border-white/[.09] bg-raised px-5 py-2.5 text-[14px] text-fg no-underline transition-colors hover:bg-hover"
                      >
                        <svg viewBox="0 0 16 16" aria-hidden="true" className="size-4" fill="currentColor">
                          <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
                        </svg>
                        <span>{secondaryCtaLabel}</span>
                      </a>
                    ) : (
                      <Link
                        href={secondaryCtaHref}
                        className="inline-flex items-center gap-2 rounded-full border border-white/[.09] bg-raised px-5 py-2.5 text-[14px] text-fg no-underline transition-colors hover:bg-hover"
                      >
                        {secondaryCtaLabel}
                      </Link>
                    ))}
                </div>
                <p
                  data-testid="footer-gateway-caption"
                  className="relative mt-7 font-mono text-[12px] leading-relaxed text-dim"
                >
                  Testnet gateway · 48-193-41-41.sslip.io · NetUID 682
                </p>
              </div>
            </div>
          </div>
        </div>

        {/* Moonlit Dawn Halo & Dense City Skyline Rising Below Finale CTA */}
        <div
          data-lp="city"
          className="lp-city-mask pointer-events-none relative z-0 -mt-6 -mb-px h-[max(230px,29.5vw)] w-full overflow-hidden sm:-mt-8 sm:h-[max(260px,29.5vw)] md:-mt-12"
        >
          <svg
            aria-hidden="true"
            viewBox="0 150 1600 470"
            preserveAspectRatio="xMidYMax slice"
            className="pointer-events-none block h-full w-full"
          >
            <defs>
              <radialGradient id="vt-dawn" cx="50%" cy="60%" r="50%">
                <stop offset="0" stopColor="#eef0f5" stopOpacity=".48" />
                <stop offset=".26" stopColor="#b4b9c6" stopOpacity=".22" />
                <stop offset=".58" stopColor="#5b6070" stopOpacity=".06" />
                <stop offset=".88" stopColor="#262933" stopOpacity=".01" />
                <stop offset="1" stopColor="#000" stopOpacity="0" />
              </radialGradient>
              <linearGradient id="vt-ground" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0" stopColor="#0d0d10" />
                <stop offset=".65" stopColor="#09090b" />
                <stop offset="1" stopColor="#09090b" />
              </linearGradient>
              <linearGradient id="vt-base-fade" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0" stopColor="#09090b" stopOpacity="0" />
                <stop offset=".6" stopColor="#09090b" stopOpacity=".75" />
                <stop offset="1" stopColor="#09090b" stopOpacity="1" />
              </linearGradient>
            </defs>
            <rect y="150" width="1600" height="470" fill="url(#vt-dawn)" />
            <path
              fill="#0b0b0d"
              d="M-20 514.7h21.3V760H-20ZM4.5 505.3h28.7V760H4.5ZM36.3 497.9h23.4V760H36.3ZM63.7 484.3h19.2V760H63.7ZM85 488.4h13.9V760H85ZM101.5 484.9h22.8V760H101.5ZM127.6 459.3h19.2V760H127.6ZM150.6 461.2h17V760H150.6ZM169.2 446.1h26.3V760H169.2ZM197.5 451h26.4V760H197.5ZM227.1 443.7h28.6V760H227.1ZM259.6 449.8h18.5V760H259.6ZM282.1 429.4h20.9V760H282.1ZM306.1 426.6h26.2V760H306.1ZM333.8 400h19.8V760H333.8ZM356.4 422.8h20.3V760H356.4ZM380.4 402.3h19.2V760H380.4ZM402.8 400.2h17.7V760H402.8ZM422.3 402.6h23.9V760H422.3ZM448.7 366.3h18.3V760H448.7ZM469.8 384h30.2V760H469.8ZM503 378.3h10.2V760H503ZM515.1 369.3h11.8V760H515.1ZM528.7 353.6h22.3V760H528.7ZM554.3 368.2h23.3V760H554.3ZM581 342.2h24.3V760H581ZM607.2 358.5h24.2V760H607.2ZM634.1 379.1h26.7V760H634.1ZM664.3 368h20.8V760H664.3ZM687.6 357.9h12V760H687.6ZM703.6 377.3h30.6V760H703.6ZM738.2 330.5h22.5V760H738.2ZM763.7 326.1h20.8V760H763.7ZM786.3 320.7h31.9V760H786.3ZM822.5 380.2h31.6V760H822.5ZM856.8 378.7h19.2V760H856.8ZM878.8 335h16V760H878.8ZM897.3 322.9h23V760H897.3ZM923.1 361.4h15.4V760H923.1ZM941.9 385.5h10.1V760H941.9ZM953.9 358.9h28V760H953.9ZM985.6 395.2h27.9V760H985.6ZM1015.6 391.2h12.5V760H1015.6ZM1031.5 357.1h25.9V760H1031.5ZM1060 395.2h26.8V760H1060ZM1090.2 359.7h10.2V760H1090.2ZM1103.4 393.7h29.3V760H1103.4ZM1135 386.7h31.6V760H1135ZM1170.9 401.8h31.8V760H1170.9ZM1205.5 421.6h12.2V760H1205.5ZM1219.4 405.8h30.6V760H1219.4ZM1252.2 419.5h30.6V760H1252.2ZM1285.1 425.6h11.4V760H1285.1ZM1298.4 428.3h18.2V760H1298.4ZM1319.8 422.4h20.1V760H1319.8ZM1343.1 444h22V760H1343.1ZM1369.4 446.3h16.6V760H1369.4ZM1388 451h15.2V760H1388ZM1405 466.3h26.3V760H1405ZM1434.1 461.5h27.2V760H1434.1ZM1464.8 464.4h18.3V760H1464.8ZM1485.6 490.9h25.6V760H1485.6ZM1514.3 497.4h25V760H1514.3ZM1543.5 486.7h12.9V760H1543.5ZM1560.1 496h22.5V760H1560.1ZM1585.5 514.3h14.9V760H1585.5ZM1604.1 510.3h11.1V760H1604.1ZM1617.9 524.3h26.6V760H1617.9Z"
            />
            <path
              fill="url(#vt-ground)"
              d="M-20 548.1h14.4V760H-20ZM-2 527.9h30.1V760H-2ZM30.2 506.4h31V760H30.2ZM63.2 502.5h37.5V760H63.2ZM103.4 491.6h23V760H103.4ZM130.9 472.8h21.6V760H130.9ZM154.4 483.1h18.8V760H154.4ZM177 455.4h16.3V760H177ZM196.6 443.8h34.9V760H196.6ZM235.8 471.5h39.5V760H235.8ZM277.9 465.7h27.1V760H277.9ZM308.8 434.9h25.4V760H308.8ZM338.5 421.7h35.7V760H338.5ZM376.7 412.2h18.3V760H376.7ZM397.5 412.1h19.9V760H397.5ZM419 386.6h35.1V760H419ZM458 400.1h34.2V760H458ZM495.6 349.8h41.4V760H495.6ZM541.5 352.7h43.8V760H541.5ZM588.3 357.8h24.1V760H588.3ZM616.9 358.3h31.2V760H616.9ZM651.8 387.7h31V760H651.8ZM684.3 327.5h43.1V760H684.3ZM730.7 285.2h32.3V760H730.7ZM767.5 316.1h34V760H767.5ZM803.4 334.3h44.6V760H803.4ZM850.8 298h20.5V760H850.8ZM874.7 325.3h44.5V760H874.7ZM922.2 328.3h21.1V760H922.2ZM945.3 361h31.1V760H945.3ZM978.7 394.1h27.5V760H978.7ZM1008.2 358.2h14.7V760H1008.2ZM1024.6 379h19.4V760H1024.6ZM1046.6 357.1h25.1V760H1046.6ZM1074.8 387.1h38.6V760H1074.8ZM1116.5 423.4h37.9V760H1116.5ZM1158.4 414.9h37.9V760H1158.4ZM1200.5 420.1h21.7V760H1200.5ZM1226.2 403.6h26.4V760H1226.2ZM1255.5 433.5h24.4V760H1255.5ZM1284.1 412.2h31.6V760H1284.1ZM1318.7 430.5h27.5V760H1318.7ZM1349.3 464h34.2V760H1349.3ZM1386.2 455.7h32.8V760H1386.2ZM1421.4 465.9h16.8V760H1421.4ZM1442.5 493.6h23.8V760H1442.5ZM1470 482.3h42.5V760H1470ZM1516.9 489.5h21V760H1516.9ZM1541 506.3h26V760H1541ZM1570.4 521.1h36.3V760H1570.4ZM1609.1 539.1h39.6V760H1609.1Z"
            />
            <g strokeWidth="1">
              <path
                d="M-20 548.1h14.4M-2 527.9h30.1M1570.4 521.1h36.3M1609.1 539.1h39.6"
                stroke="rgba(255,255,255,0.12)"
              />
              <path
                d="M30.2 506.4h31M63.2 502.5h37.5M1516.9 489.5h21M1541 506.3h26"
                stroke="rgba(255,255,255,0.16)"
              />
              <path
                d="M103.4 491.6h23M130.9 472.8h21.6M1442.5 493.6h23.8M1470 482.3h42.5"
                stroke="rgba(255,255,255,0.2)"
              />
              <path
                d="M154.4 483.1h18.8M177 455.4h16.3M196.6 443.8h34.9M1386.2 455.7h32.8M1421.4 465.9h16.8"
                stroke="rgba(255,255,255,0.24)"
              />
              <path
                d="M235.8 471.5h39.5M1318.7 430.5h27.5M1349.3 464h34.2"
                stroke="rgba(255,255,255,0.28)"
              />
              <path
                d="M277.9 465.7h27.1M308.8 434.9h25.4M1255.5 433.5h24.4M1284.1 412.2h31.6"
                stroke="rgba(255,255,255,0.32)"
              />
              <path
                d="M338.5 421.7h35.7M376.7 412.2h18.3M397.5 412.1h19.9M1200.5 420.1h21.7M1226.2 403.6h26.4"
                stroke="rgba(255,255,255,0.36)"
              />
              <path
                d="M419 386.6h35.1M458 400.1h34.2M1116.5 423.4h37.9M1158.4 414.9h37.9"
                stroke="rgba(255,255,255,0.4)"
              />
              <path
                d="M495.6 349.8h41.4M1046.6 357.1h25.1M1074.8 387.1h38.6"
                stroke="rgba(255,255,255,0.44)"
              />
              <path
                d="M541.5 352.7h43.8M588.3 357.8h24.1M1008.2 358.2h14.7M1024.6 379h19.4"
                stroke="rgba(255,255,255,0.48)"
              />
              <path
                d="M616.9 358.3h31.2M651.8 387.7h31M922.2 328.3h21.1M945.3 361h31.1M978.7 394.1h27.5"
                stroke="rgba(255,255,255,0.52)"
              />
              <path
                d="M684.3 327.5h43.1M874.7 325.3h44.5"
                stroke="rgba(255,255,255,0.56)"
              />
              <path
                d="M730.7 285.2h32.3M767.5 316.1h34M803.4 334.3h44.6M850.8 298h20.5"
                stroke="rgba(255,255,255,0.6)"
              />
              <path
                d="M600.4 357.8v-18M784.5 316.1v-18M861 298v-18M897 325.3v-18M932.7 328.3v-18M1015.6 358.2v-18M1034.3 379v-18M1059.2 357.1v-18M1135.4 423.4v-18"
                stroke="rgba(255,255,255,.35)"
              />
            </g>
            {/* Lit skyscraper windows */}
            <g fill="#fff">
              <path d="M114.6 508.2h1.6v1.6h-1.6zM434.2 434.2h1.6v1.6h-1.6zM808.8 374.9h1.6v1.6h-1.6zM859.4 376.3h1.6v1.6h-1.6zM965.6 417.3h1.6v1.6h-1.6z" opacity="0.32" />
              <path d="M328.8 450.5h1.6v1.6h-1.6zM529.2 406.8h1.6v1.6h-1.6zM671.4 406.3h1.6v1.6h-1.6zM965.3 402.9h1.6v1.6h-1.6zM1016 383.4h1.6v1.6h-1.6z" opacity="0.6" />
              <path d="M386.2 452h1.6v1.6h-1.6zM756.5 337.2h1.6v1.6h-1.6zM741.4 353h1.6v1.6h-1.6z" opacity="0.52" />
              <path d="M431 447.2h1.6v1.6h-1.6zM632.4 401.6h1.6v1.6h-1.6zM748.9 343.4h1.6v1.6h-1.6zM831.3 403.2h1.6v1.6h-1.6zM866.6 418.8h1.6v1.6h-1.6zM1524.1 502.8h1.6v1.6h-1.6z" opacity="0.64" />
              <path d="M432.7 434.7h1.6v1.6h-1.6zM933.1 351h1.6v1.6h-1.6z" opacity="0.24" />
              <path d="M526.5 405.2h1.6v1.6h-1.6zM833.1 405.2h1.6v1.6h-1.6zM927.6 394.8h1.6v1.6h-1.6zM953.2 374.9h1.6v1.6h-1.6z" opacity="0.56" />
              <path d="M600.9 421.1h1.6v1.6h-1.6zM1215.6 453.2h1.6v1.6h-1.6z" opacity="0.44" />
              <path d="M704.6 423.8h1.6v1.6h-1.6zM898.8 355.6h1.6v1.6h-1.6z" opacity="0.68" />
              <path d="M713.7 396h1.6v1.6h-1.6zM858.3 379.6h1.6v1.6h-1.6zM1489.9 500.9h1.6v1.6h-1.6z" opacity="0.72" />
              <path d="M715.7 338.8h1.6v1.6h-1.6zM879.6 411.6h1.6v1.6h-1.6zM894.1 415.5h1.6v1.6h-1.6zM1056.7 436.8h1.6v1.6h-1.6z" opacity="0.28" />
              <path d="M844.6 423.3h1.6v1.6h-1.6zM926.7 361.2h1.6v1.6h-1.6z" opacity="0.76" />
              <path d="M1012 431h1.6v1.6h-1.6z" opacity="0.36" />
              <path d="M1014.6 398.6h1.6v1.6h-1.6zM1064.5 388.2h1.6v1.6h-1.6z" opacity="0.48" />
              <path d="M1533.4 505.9h1.6v1.6h-1.6z" opacity="0.4" />
            </g>
            {/* Beacon Antennas Skyline */}
            <g>
              <g>
                <path d="M563.4 332.7V352.7" stroke="rgba(255,255,255,.35)" />
                <rect x="558.4" y="321.7" width="10" height="10" fill="#000" stroke="#fff" strokeWidth="1" />
                <rect x="561.4" y="324.7" width="4" height="4" fill="#fff" />
              </g>
              <g>
                <path d="M784.5 296.1V316.1" stroke="rgba(255,255,255,.35)" />
                <rect x="779.5" y="285.1" width="10" height="10" fill="#000" stroke="#fff" strokeWidth="1" />
                <rect x="782.5" y="288.1" width="4" height="4" fill="#FF451A" />
              </g>
              <g>
                <path d="M992.4 374.1V394.1" stroke="rgba(255,255,255,.35)" />
                <rect x="987.4" y="363.1" width="10" height="10" fill="#000" stroke="#fff" strokeWidth="1" />
                <rect x="990.4" y="366.1" width="4" height="4" fill="#fff" />
              </g>
              <g>
                <path d="M1211.4 400.1V420.1" stroke="rgba(255,255,255,.35)" />
                <rect x="1206.4" y="389.1" width="10" height="10" fill="#000" stroke="#fff" strokeWidth="1" />
                <rect x="1209.4" y="392.1" width="4" height="4" fill="#fff" />
              </g>
            </g>
            <rect y="520" width="1600" height="100" fill="url(#vt-base-fade)" />
          </svg>
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-x-0 bottom-0 h-16 bg-gradient-to-b from-transparent to-[#09090b]"
          />
        </div>
      </div>

      <div className="relative z-10 -mt-px">
        <footer className="bg-[#09090b]">
          <FooterColumns engineLabel={engineLabel} />
        </footer>
      </div>
    </section>
  );
}
