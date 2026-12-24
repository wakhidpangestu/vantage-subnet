"use client";

import React, { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { motion, useReducedMotion, useSpring, useTransform } from "framer-motion";

export interface DockItem {
  id: string;
  href: string;
  label: string;
  active: boolean;
  Icon: React.ComponentType<{ className?: string }>;
  /** Set for sections of the current page: scrolls there instead of routing. */
  onSelect?: () => void;
}

interface MobileDockNavProps {
  items: readonly DockItem[];
  /** External link cell. It is tap-only: the capsule never lands on it. */
  external: Pick<DockItem, "href" | "label" | "Icon">;
}

/** Hold time before the capsule jumps to a finger resting on an inactive item. */
const HOLD_MS = 160;
const HELD_SCALE = 1.2;
const NAV_PADDING = 4;

const cellClass =
  "relative flex h-[48px] flex-col items-center justify-center gap-1 rounded-full px-1 no-underline transition-colors";
const labelClass =
  "whitespace-nowrap text-[10px] font-medium leading-none tracking-[-0.01em]";

export function MobileDockNav({ items, external }: MobileDockNavProps) {
  const router = useRouter();
  const reduceMotion = useReducedMotion();
  const navRef = useRef<HTMLElement | null>(null);

  const activeIndex = items.findIndex((item) => item.active);
  const lastIndex = items.length - 1;

  // Index under the finger, kept after release until the new route takes over.
  const [previewIndex, setPreviewIndex] = useState<number | null>(null);
  const [held, setHeld] = useState(false);
  const shownIndex = previewIndex ?? activeIndex;

  const position = useSpring(Math.max(activeIndex, 0), { stiffness: 520, damping: 42, mass: 0.8 });
  const scale = useSpring(1, { stiffness: 420, damping: 26, mass: 0.7 });
  const x = useTransform(position, (value) => `${value * 100}%`);

  const press = useRef<{ pointerId: number; clientX: number; grabbed: boolean } | null>(null);
  const holdTimer = useRef(0);
  const suppressClickUntil = useRef(0);
  const wasHidden = useRef(activeIndex < 0);

  function moveTo(value: number, instant = false) {
    if (instant || reduceMotion) position.jump(value);
    else position.set(value);
  }

  useEffect(() => {
    if (press.current?.grabbed) return;
    if (activeIndex >= 0) {
      // Fading in from hidden: appear in place instead of sliding across the bar.
      if (wasHidden.current) position.jump(activeIndex);
      else if (reduceMotion) position.jump(activeIndex);
      else position.set(activeIndex);
    }
    wasHidden.current = activeIndex < 0;
    setPreviewIndex(null);
  }, [activeIndex, position, reduceMotion]);

  useEffect(() => {
    // Before the hold fires there is no pointer capture, so a release outside the bar only reaches the window.
    const dropPendingPress = (e: PointerEvent) => {
      if (press.current?.pointerId !== e.pointerId || press.current.grabbed) return;
      window.clearTimeout(holdTimer.current);
      press.current = null;
    };
    window.addEventListener("pointerup", dropPendingPress);
    window.addEventListener("pointercancel", dropPendingPress);
    return () => {
      window.clearTimeout(holdTimer.current);
      window.removeEventListener("pointerup", dropPendingPress);
      window.removeEventListener("pointercancel", dropPendingPress);
    };
  }, []);

  /** Pointer x as a fractional item index, where 0 is the center of the first cell. */
  function indexAt(clientX: number) {
    const rect = navRef.current!.getBoundingClientRect();
    const cell = (rect.width - NAV_PADDING * 2) / (items.length + 1);
    return (clientX - rect.left - NAV_PADDING) / cell - 0.5;
  }

  const nearest = (raw: number) => Math.min(lastIndex, Math.max(0, Math.round(raw)));

  function follow(clientX: number, instant = false) {
    const raw = indexAt(clientX);
    const clamped = Math.min(lastIndex, Math.max(0, raw));
    // Soft resistance past the first and last item.
    const overshoot = Math.max(-0.12, Math.min(0.12, (raw - clamped) * 0.15));
    moveTo(clamped + overshoot, instant);
    setPreviewIndex(nearest(raw));
  }

  function grab() {
    const current = press.current;
    if (!current || current.grabbed) return;
    current.grabbed = true;
    navRef.current?.setPointerCapture(current.pointerId);
    setHeld(true);
    if (!reduceMotion) scale.set(HELD_SCALE);
    follow(current.clientX, shownIndex < 0);
  }

  function release() {
    window.clearTimeout(holdTimer.current);
    press.current = null;
    setHeld(false);
    scale.set(1);
  }

  function onPointerDown(e: React.PointerEvent) {
    if (press.current || !e.isPrimary || e.button !== 0) return;
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const raw = indexAt(e.clientX);
    if (raw > lastIndex + 0.5) return;
    press.current = { pointerId: e.pointerId, clientX: e.clientX, grabbed: false };
    if (nearest(raw) === activeIndex) grab();
    else holdTimer.current = window.setTimeout(grab, HOLD_MS);
  }

  function onPointerMove(e: React.PointerEvent) {
    const current = press.current;
    if (!current || current.pointerId !== e.pointerId) return;
    if (!current.grabbed) {
      // A swipe that starts before the hold fires still picks the capsule up.
      if (Math.abs(e.clientX - current.clientX) < 8) return;
      window.clearTimeout(holdTimer.current);
      current.clientX = e.clientX;
      grab();
      return;
    }
    current.clientX = e.clientX;
    follow(e.clientX);
  }

  function onPointerUp(e: React.PointerEvent) {
    const current = press.current;
    if (!current || current.pointerId !== e.pointerId) return;
    const { grabbed } = current;
    release();
    if (!grabbed) return; // Quick tap: the link handles it.

    suppressClickUntil.current = performance.now() + 400;
    const index = nearest(indexAt(e.clientX));
    const item = items[index];
    moveTo(index);
    if (item.onSelect) {
      setPreviewIndex(null);
      item.onSelect();
    } else {
      if (item.active) setPreviewIndex(null);
      router.push(item.href);
    }
  }

  function onPointerCancel(e: React.PointerEvent) {
    if (press.current?.pointerId !== e.pointerId) return;
    release();
    setPreviewIndex(null);
    if (activeIndex >= 0) moveTo(activeIndex);
  }

  function onClickCapture(e: React.MouseEvent) {
    // detail is 0 for keyboard activation, which must always go through.
    if (e.detail > 0 && performance.now() < suppressClickUntil.current) {
      e.preventDefault();
      e.stopPropagation();
    }
  }

  function onItemClick(e: React.MouseEvent, item: DockItem, index: number) {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    moveTo(index, shownIndex < 0);
    if (item.onSelect) {
      e.preventDefault();
      item.onSelect();
    } else if (!item.active) {
      setPreviewIndex(index);
    }
  }

  return (
    <nav
      ref={navRef}
      aria-label="Mobile navigation"
      className="dock-nav pointer-events-auto relative grid h-[56px] flex-1 grid-cols-4 items-center rounded-full p-1"
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerCancel={onPointerCancel}
      onClickCapture={onClickCapture}
      onContextMenu={(e) => {
        if (press.current) e.preventDefault();
      }}
    >
      {/* Glass is a sibling, not the parent, so the capsule can grow past the bar and blur what is behind it. */}
      <div aria-hidden="true" className="ios-liquid-glass !absolute inset-0 rounded-full" />
      <motion.div
        aria-hidden="true"
        data-testid="dock-capsule"
        data-held={held || undefined}
        className="dock-capsule"
        style={{ x, scale, opacity: shownIndex < 0 ? 0 : 1 }}
      />

      {items.map((item, index) => {
        const { Icon } = item;
        const lit = index === shownIndex;
        return (
          <Link
            key={item.id}
            href={item.href}
            draggable={false}
            aria-current={item.active ? "page" : undefined}
            onClick={(e) => onItemClick(e, item, index)}
            className={`${cellClass} ${lit ? "text-[#FF5A33]" : "text-white/65 hover:text-white/90"}`}
          >
            <span
              className={`flex flex-col items-center gap-1 transition-transform duration-200 ease-out motion-reduce:transition-none ${
                held && lit ? "scale-110 motion-reduce:scale-100" : ""
              }`}
            >
              <Icon className="size-[18px] shrink-0" />
              <span className={labelClass}>{item.label}</span>
            </span>
          </Link>
        );
      })}

      <a
        href={external.href}
        target="_blank"
        rel="noopener noreferrer"
        draggable={false}
        className={`${cellClass} text-white/65 hover:text-white/90`}
      >
        <external.Icon className="size-[17px] shrink-0" />
        <span className={labelClass}>{external.label}</span>
      </a>
    </nav>
  );
}
