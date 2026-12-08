"use client";

import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";
import { SfCheckIcon, SfChevronDownIcon } from "./AppleIcons";

export interface VantageSelectOption<T extends string = string> {
  value: T;
  label: string;
  badge?: string;
  description?: string;
}

export interface VantageSelectProps<T extends string = string> {
  id?: string;
  ariaLabel?: string;
  value: T;
  options: readonly VantageSelectOption<T>[];
  onChange: (value: T) => void;
  size?: "sm" | "md";
  mono?: boolean;
  disabled?: boolean;
  className?: string;
  triggerClassName?: string;
  placeholder?: string;
}

interface PopoverCoords {
  top: number;
  left: number;
  width: number;
  maxHeight: number;
  placement: "bottom" | "top";
}

export function VantageSelect<T extends string = string>({
  id,
  ariaLabel,
  value,
  options,
  onChange,
  size = "md",
  mono = true,
  disabled = false,
  className = "",
  triggerClassName = "",
  placeholder = "Select...",
}: VantageSelectProps<T>) {
  const generatedId = useId();
  const triggerId = id ?? `vantage-select-${generatedId}`;
  const listboxId = `${triggerId}-listbox`;

  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);
  const optionRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const [open, setOpen] = useState(false);
  const [mounted, setMounted] = useState(false);
  const [coords, setCoords] = useState<PopoverCoords | null>(null);

  const selectedIndex = useMemo(
    () => options.findIndex((opt) => opt.value === value),
    [options, value],
  );
  const [activeIndex, setActiveIndex] = useState(() => Math.max(0, selectedIndex));

  useEffect(() => {
    setMounted(true);
  }, []);

  const selectedOption = selectedIndex >= 0 ? options[selectedIndex] : undefined;

  const updatePosition = useCallback(() => {
    const el = triggerRef.current;
    if (!el || typeof window === "undefined") return;
    const rect = el.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const gap = 6;
    const edgePad = 12;
    // Leave safe clearance above the mobile bottom Liquid Glass dock when narrow
    const bottomDockClearance = vw < 768 ? 84 : 16;
    const spaceBelow = Math.max(0, vh - rect.bottom - gap - bottomDockClearance);
    const spaceAbove = Math.max(0, rect.top - gap - edgePad);
    const desiredMax = 256; // max-h-64
    const placeTop = spaceBelow < 180 && spaceAbove > spaceBelow;
    const avail = placeTop ? spaceAbove : spaceBelow;
    const maxHeight = Math.max(120, Math.min(desiredMax, avail));
    const width = Math.min(Math.max(rect.width, 180), vw - edgePad * 2);
    const left = Math.max(edgePad, Math.min(rect.left, vw - width - edgePad));
    const top = placeTop ? Math.max(edgePad, rect.top - gap) : rect.bottom + gap;

    setCoords({
      top,
      left,
      width,
      maxHeight,
      placement: placeTop ? "top" : "bottom",
    });
  }, []);

  useLayoutEffect(() => {
    if (!open) return;
    updatePosition();
  }, [open, updatePosition, options.length]);

  useEffect(() => {
    if (!open) return;

    const handlePointerDown = (e: PointerEvent) => {
      const target = e.target as Node | null;
      if (!target) return;
      if (triggerRef.current?.contains(target)) return;
      if (popoverRef.current?.contains(target)) return;
      setOpen(false);
    };

    const handleScroll = (e: Event) => {
      const target = e.target as Node | null;
      if (target && popoverRef.current?.contains(target)) {
        return;
      }
      setOpen(false);
    };

    const handleResize = () => {
      setOpen(false);
    };

    document.addEventListener("pointerdown", handlePointerDown, true);
    window.addEventListener("scroll", handleScroll, true);
    window.addEventListener("resize", handleResize);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown, true);
      window.removeEventListener("scroll", handleScroll, true);
      window.removeEventListener("resize", handleResize);
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const btn = optionRefs.current[activeIndex];
    if (btn) {
      btn.scrollIntoView({ block: "nearest" });
    }
  }, [open, activeIndex]);

  const openMenu = useCallback(
    (initialIdx?: number) => {
      if (disabled || options.length === 0) return;
      const idx =
        typeof initialIdx === "number"
          ? initialIdx
          : selectedIndex >= 0
            ? selectedIndex
            : 0;
      setActiveIndex(idx);
      setOpen(true);
    },
    [disabled, options.length, selectedIndex],
  );

  const commitValue = useCallback(
    (opt: VantageSelectOption<T>) => {
      onChange(opt.value);
      setOpen(false);
      triggerRef.current?.focus();
    },
    [onChange],
  );

  const handleKeyDown = (e: React.KeyboardEvent<HTMLElement>) => {
    if (disabled || options.length === 0) return;
    if (!open) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openMenu();
      }
      return;
    }

    switch (e.key) {
      case "ArrowDown":
        e.preventDefault();
        setActiveIndex((prev) => (prev + 1) % options.length);
        break;
      case "ArrowUp":
        e.preventDefault();
        setActiveIndex((prev) => (prev - 1 + options.length) % options.length);
        break;
      case "Home":
        e.preventDefault();
        setActiveIndex(0);
        break;
      case "End":
        e.preventDefault();
        setActiveIndex(options.length - 1);
        break;
      case "Enter":
      case " ": {
        e.preventDefault();
        const chosen = options[activeIndex];
        if (chosen) commitValue(chosen);
        break;
      }
      case "Escape":
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
        break;
      case "Tab":
        setOpen(false);
        break;
      default:
        break;
    }
  };

  const sizeClasses =
    size === "sm"
      ? "h-[34px] rounded-[10px] px-2.5 text-[12.5px]"
      : "h-12 rounded-tile px-3.5 text-[16px] sm:text-[13px]";

  const triggerStateClasses = open
    ? "border-white/25 bg-[#151518] text-fg shadow-[0_0_0_3px_rgba(255,255,255,0.05)]"
    : "border-white/[0.10] bg-inset text-fg hover:border-white/20";

  const popoverNode =
    open && mounted && coords
      ? createPortal(
          <div
            ref={popoverRef}
            id={listboxId}
            role="listbox"
            aria-label={ariaLabel}
            tabIndex={-1}
            onKeyDown={handleKeyDown}
            style={{
              position: "fixed",
              top: coords.top,
              left: coords.left,
              width: coords.width,
              maxHeight: coords.maxHeight,
              transform: coords.placement === "top" ? "translateY(-100%)" : undefined,
            }}
            className={`vantage-select-popover z-[120] overflow-y-auto rounded-2xl border border-white/[0.12] bg-[#111114]/95 py-1.5 backdrop-blur-xl shadow-[0_20px_50px_-12px_rgba(0,0,0,0.85),inset_0_1px_0_rgba(255,255,255,0.08)] focus:outline-none ${
              mono ? "font-mono" : "font-sans"
            }`}
          >
            {options.map((opt, idx) => {
              const isSelected = opt.value === value;
              const isActive = idx === activeIndex;
              return (
                <button
                  key={opt.value}
                  ref={(el) => {
                    optionRefs.current[idx] = el;
                  }}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => commitValue(opt)}
                  className={`mx-1.5 my-0.5 flex min-h-[40px] w-[calc(100%-12px)] items-center justify-between gap-2.5 rounded-xl px-3 py-2 text-left text-[13px] transition-colors ${
                    isSelected
                      ? "bg-white/[0.10] text-white"
                      : isActive
                        ? "bg-white/[0.07] text-white"
                        : "text-text hover:bg-white/[0.07] hover:text-white"
                  }`}
                >
                  <span className="min-w-0 flex-1 truncate">{opt.label}</span>
                  <span className="flex shrink-0 items-center gap-2">
                    {opt.badge && (
                      <span className="rounded-md border border-white/[0.1] bg-white/[0.04] px-1.5 py-0.5 text-[10.5px] text-dim">
                        {opt.badge}
                      </span>
                    )}
                    <span className="inline-flex size-4 items-center justify-center">
                      {isSelected && (
                        <SfCheckIcon className="size-3.5 text-mint" aria-hidden="true" />
                      )}
                    </span>
                  </span>
                </button>
              );
            })}
          </div>,
          document.body,
        )
      : null;

  return (
    <div className={`relative min-w-0 ${className}`}>
      <button
        ref={triggerRef}
        id={triggerId}
        type="button"
        disabled={disabled}
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listboxId : undefined}
        onClick={() => (open ? setOpen(false) : openMenu())}
        onKeyDown={handleKeyDown}
        className={`flex w-full items-center justify-between gap-2 border transition-colors focus:outline-none disabled:cursor-not-allowed disabled:opacity-50 ${
          mono ? "font-mono" : "font-sans"
        } ${sizeClasses} ${triggerStateClasses} ${triggerClassName}`}
      >
        <span className="min-w-0 flex-1 truncate text-left">
          {selectedOption ? selectedOption.label : placeholder}
        </span>
        <SfChevronDownIcon
          className={`size-3.5 shrink-0 text-dim transition-transform duration-150 ${
            open ? "rotate-180 text-fg" : ""
          }`}
          aria-hidden="true"
        />
      </button>
      {popoverNode}
    </div>
  );
}
