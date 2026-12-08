import React from "react";

interface IconProps {
  className?: string;
  strokeWidth?: number;
}

/**
 * SF Symbols-style hierarchical filled Inspector icon (layered card + inspection lens).
 * Visually distinct from the nav HowItWorks icon.
 */
export function SfInspectorIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <rect
        x="3.2"
        y="3.2"
        width="13.8"
        height="17.6"
        rx="3.4"
        fill="currentColor"
        fillOpacity="0.28"
      />
      <rect x="5.8" y="6.8" width="6.2" height="1.8" rx="0.9" fill="currentColor" fillOpacity="0.7" />
      <rect x="5.8" y="10.2" width="4.4" height="1.8" rx="0.9" fill="currentColor" fillOpacity="0.5" />
      <circle
        cx="14.6"
        cy="14.2"
        r="4.2"
        fill="currentColor"
        fillOpacity="0.18"
        stroke="currentColor"
        strokeWidth="2.1"
      />
      <path
        d="M17.8 17.4L20.8 20.4"
        stroke="currentColor"
        strokeWidth="2.3"
        strokeLinecap="round"
      />
    </svg>
  );
}

/**
 * SF Symbols-style hierarchical filled Globe icon for Telemetry.
 */
export function SfTelemetryGlobeIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <circle cx="12" cy="12" r="9.2" fill="currentColor" fillOpacity="0.22" />
      <circle cx="12" cy="12" r="8.6" stroke="currentColor" strokeWidth="1.9" />
      <ellipse cx="12" cy="12" rx="4.1" ry="8.6" stroke="currentColor" strokeWidth="1.75" />
      <path d="M3.8 12H20.2" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" />
      <path
        d="M5.4 7.8H18.6M5.4 16.2H18.6"
        stroke="currentColor"
        strokeOpacity="0.65"
        strokeWidth="1.45"
        strokeLinecap="round"
      />
    </svg>
  );
}

/**
 * SF Symbols-style bold slider.horizontal.3 icon for Simulator.
 */
export function SfSimulatorSlidersIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <rect x="3" y="5.1" width="18" height="2.3" rx="1.15" fillOpacity="0.4" />
      <circle cx="9.2" cy="6.25" r="2.55" />
      <rect x="3" y="10.85" width="18" height="2.3" rx="1.15" fillOpacity="0.4" />
      <circle cx="15.4" cy="12" r="2.55" />
      <rect x="3" y="16.6" width="18" height="2.3" rx="1.15" fillOpacity="0.4" />
      <circle cx="7.8" cy="17.75" r="2.55" />
    </svg>
  );
}

/**
 * SF Symbols-style solid exclamationmark.shield.fill with evenodd cutout.
 */
export function SfGuardShieldIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M11.38 2.45C11.78 2.29 12.22 2.29 12.62 2.45L19.12 5.02C19.66 5.23 20 5.75 20 6.33V11.35C20 16.58 16.62 20.66 12.46 22.02C12.16 22.12 11.84 22.12 11.54 22.02C7.38 20.66 4 16.58 4 11.35V6.33C4 5.75 4.34 5.23 4.88 5.02L11.38 2.45ZM12 7.1C12.61 7.1 13.1 7.59 13.1 8.2V12.55C13.1 13.16 12.61 13.65 12 13.65C11.39 13.65 10.9 13.16 10.9 12.55V8.2C10.9 7.59 11.39 7.1 12 7.1ZM12 15.15C11.31 15.15 10.75 15.71 10.75 16.4C10.75 17.09 11.31 17.65 12 17.65C12.69 17.65 13.25 17.09 13.25 16.4C13.25 15.71 12.69 15.15 12 15.15Z"
      />
    </svg>
  );
}

/**
 * SF Symbols-style solid checkmark.shield.fill with evenodd cutout.
 */
export function SfShieldCheckIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M11.38 2.45C11.78 2.29 12.22 2.29 12.62 2.45L19.12 5.02C19.66 5.23 20 5.75 20 6.33V11.35C20 16.58 16.62 20.66 12.46 22.02C12.16 22.12 11.84 22.12 11.54 22.02C7.38 20.66 4 16.58 4 11.35V6.33C4 5.75 4.34 5.23 4.88 5.02L11.38 2.45ZM16.32 9.48C16.75 9.05 16.75 8.35 16.32 7.92C15.89 7.49 15.19 7.49 14.76 7.92L10.85 11.83L9.24 10.22C8.81 9.79 8.11 9.79 7.68 10.22C7.25 10.65 7.25 11.35 7.68 11.78L10.07 14.17C10.5 14.6 11.2 14.6 11.63 14.17L16.32 9.48Z"
      />
    </svg>
  );
}

export function SfLockIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path
        d="M7.5 10V7.7C7.5 5.1 9.5 3.1 12 3.1C14.5 3.1 16.5 5.1 16.5 7.7V10"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.3"
        strokeLinecap="round"
      />
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M5.2 12.2C5.2 10.76 6.36 9.6 7.8 9.6H16.2C17.64 9.6 18.8 10.76 18.8 12.2V18.3C18.8 19.74 17.64 20.9 16.2 20.9H7.8C6.36 20.9 5.2 19.74 5.2 18.3V12.2ZM12 13.3C11.17 13.3 10.5 13.97 10.5 14.8C10.5 15.35 10.8 15.84 11.25 16.1V17.4C11.25 17.81 11.59 18.15 12 18.15C12.41 18.15 12.75 17.81 12.75 17.4V16.1C13.2 15.84 13.5 15.35 13.5 14.8C13.5 13.97 12.83 13.3 12 13.3Z"
      />
    </svg>
  );
}

export function SfPlayIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path d="M7.6 4.82C6.46 4.14 5 4.96 5 6.29V17.71C5 19.04 6.46 19.86 7.6 19.18L17.28 13.47C18.4 12.81 18.4 11.19 17.28 10.53L7.6 4.82Z" />
    </svg>
  );
}

export function SfPauseIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <rect x="6" y="4.5" width="4.4" height="15" rx="1.8" />
      <rect x="13.6" y="4.5" width="4.4" height="15" rx="1.8" />
    </svg>
  );
}

export function SfRefreshIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <path
        d="M19.2 12A7.2 7.2 0 1 1 17.1 6.9L19.6 9.2"
        stroke="currentColor"
        strokeWidth="2.3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M19.8 4.4V9.4H14.8"
        stroke="currentColor"
        strokeWidth="2.3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SfCheckIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <path
        d="M5.2 12.6L9.8 17.2L18.8 7.2"
        stroke="currentColor"
        strokeWidth="2.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SfCheckCircleIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M12 2.4C6.7 2.4 2.4 6.7 2.4 12C2.4 17.3 6.7 21.6 12 21.6C17.3 21.6 21.6 17.3 21.6 12C21.6 6.7 17.3 2.4 12 2.4ZM16.48 9.88C16.91 9.45 16.91 8.75 16.48 8.32C16.05 7.89 15.35 7.89 14.92 8.32L10.85 12.39L9.08 10.62C8.65 10.19 7.95 10.19 7.52 10.62C7.09 11.05 7.09 11.75 7.52 12.18L10.07 14.73C10.5 15.16 11.2 15.16 11.63 14.73L16.48 9.88Z"
      />
    </svg>
  );
}

export function SfClockIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M12 2.4C6.7 2.4 2.4 6.7 2.4 12C2.4 17.3 6.7 21.6 12 21.6C17.3 21.6 21.6 17.3 21.6 12C21.6 6.7 17.3 2.4 12 2.4ZM12 6.8C12.61 6.8 13.1 7.29 13.1 7.9V11.54L15.62 13.05C16.14 13.36 16.31 14.04 16 14.56C15.69 15.08 15.01 15.25 14.49 14.94L11.44 13.11C11.11 12.91 10.9 12.55 10.9 12.16V7.9C10.9 7.29 11.39 6.8 12 6.8Z"
      />
    </svg>
  );
}

export function SfAlertTriangleIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M10.45 4.22C11.14 3.01 12.86 3.01 13.55 4.22L20.9 17.16C21.58 18.36 20.72 19.85 19.35 19.85H4.65C3.28 19.85 2.42 18.36 3.1 17.16L10.45 4.22ZM12 8.75C12.61 8.75 13.1 9.24 13.1 9.85V13.4C13.1 14.01 12.61 14.5 12 14.5C11.39 14.5 10.9 14.01 10.9 13.4V9.85C10.9 9.24 11.39 8.75 12 8.75ZM12 15.85C11.34 15.85 10.8 16.39 10.8 17.05C10.8 17.71 11.34 18.25 12 18.25C12.66 18.25 13.2 17.71 13.2 17.05C13.2 16.39 12.66 15.85 12 15.85Z"
      />
    </svg>
  );
}

export function SfCopyIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <rect x="3.5" y="7.2" width="11.5" height="13.3" rx="2.6" fillOpacity="0.45" />
      <rect x="8.8" y="3.5" width="11.7" height="13.5" rx="2.6" />
    </svg>
  );
}

export function SfDownloadIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M12 2.4C6.7 2.4 2.4 6.7 2.4 12C2.4 17.3 6.7 21.6 12 21.6C17.3 21.6 21.6 17.3 21.6 12C21.6 6.7 17.3 2.4 12 2.4ZM12 7.1C12.61 7.1 13.1 7.59 13.1 8.2V12.88L14.67 11.31C15.1 10.88 15.8 10.88 16.23 11.31C16.66 11.74 16.66 12.44 16.23 12.87L12.78 16.32C12.35 16.75 11.65 16.75 11.22 16.32L7.77 12.87C7.34 12.44 7.34 11.74 7.77 11.31C8.2 10.88 8.9 10.88 9.33 11.31L10.9 12.88V8.2C10.9 7.59 11.39 7.1 12 7.1Z"
      />
    </svg>
  );
}

export function SfExternalLinkIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <path
        d="M14.2 5.2H18.8V9.8M18.4 5.6L10.4 13.6"
        stroke="currentColor"
        strokeWidth="2.3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M18.6 13.8V16.8C18.6 18.02 17.62 19 16.4 19H7.2C5.98 19 5 18.02 5 16.8V7.6C5 6.38 5.98 5.4 7.2 5.4H10.2"
        stroke="currentColor"
        strokeOpacity="0.65"
        strokeWidth="2.1"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function SfChevronRightIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <path
        d="M9.2 5.8L15.4 12L9.2 18.2"
        stroke="currentColor"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SfChevronDownIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <path
        d="M5.8 9.2L12 15.4L18.2 9.2"
        stroke="currentColor"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SfChevronUpIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <path
        d="M5.8 14.8L12 8.6L18.2 14.8"
        stroke="currentColor"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SfXIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <path
        d="M6.4 6.4L17.6 17.6M17.6 6.4L6.4 17.6"
        stroke="currentColor"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function SfListIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <circle cx="4.8" cy="6.5" r="1.65" />
      <rect x="8.6" y="5.3" width="11.6" height="2.4" rx="1.2" />
      <circle cx="4.8" cy="12" r="1.65" />
      <rect x="8.6" y="10.8" width="11.6" height="2.4" rx="1.2" fillOpacity="0.72" />
      <circle cx="4.8" cy="17.5" r="1.65" />
      <rect x="8.6" y="16.3" width="11.6" height="2.4" rx="1.2" fillOpacity="0.5" />
    </svg>
  );
}

export function SfActivityIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <rect x="2.6" y="2.6" width="18.8" height="18.8" rx="5" fill="currentColor" fillOpacity="0.16" />
      <path
        d="M5.2 12.4H8.2L10.2 7.4L13.6 16.6L15.8 12.4H18.8"
        stroke="currentColor"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SfEyeIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M12 5.4C6.95 5.4 3.05 9.1 2.15 11.42C1.95 11.8 1.95 12.2 2.15 12.58C3.05 14.9 6.95 18.6 12 18.6C17.05 18.6 20.95 14.9 21.85 12.58C22.05 12.2 22.05 11.8 21.85 11.42C20.95 9.1 17.05 5.4 12 5.4ZM12 8.2C9.9 8.2 8.2 9.9 8.2 12C8.2 14.1 9.9 15.8 12 15.8C14.1 15.8 15.8 14.1 15.8 12C15.8 9.9 14.1 8.2 12 8.2ZM12 10.3C12.94 10.3 13.7 11.06 13.7 12C13.7 12.94 12.94 13.7 12 13.7C11.06 13.7 10.3 12.94 10.3 12C10.3 11.06 11.06 10.3 12 10.3Z"
      />
    </svg>
  );
}

export function SfWaypointsIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <path
        d="M7.2 7.2L16.8 12L7.2 16.8"
        stroke="currentColor"
        strokeOpacity="0.55"
        strokeWidth="2.1"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="6.5" cy="7" r="2.9" fill="currentColor" />
      <circle cx="17.5" cy="12" r="2.9" fill="currentColor" />
      <circle cx="6.5" cy="17" r="2.9" fill="currentColor" fillOpacity="0.7" />
    </svg>
  );
}

export function SfFilterIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <rect x="3.5" y="5.5" width="17" height="2.6" rx="1.3" />
      <rect x="6.5" y="10.7" width="11" height="2.6" rx="1.3" fillOpacity="0.75" />
      <rect x="9.5" y="15.9" width="5" height="2.6" rx="1.3" fillOpacity="0.5" />
    </svg>
  );
}

export function SfRadioIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <circle cx="12" cy="12" r="2.6" fill="currentColor" />
      <path
        d="M8.1 8.1A5.5 5.5 0 0 0 8.1 15.9M15.9 8.1A5.5 5.5 0 0 1 15.9 15.9"
        stroke="currentColor"
        strokeWidth="2.1"
        strokeLinecap="round"
      />
      <path
        d="M5.1 5.1A9.8 9.8 0 0 0 5.1 18.9M18.9 5.1A9.8 9.8 0 0 1 18.9 18.9"
        stroke="currentColor"
        strokeOpacity="0.48"
        strokeWidth="2.1"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function SfSparklesIcon({ className = "size-4" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path d="M10.5 3.2L12.1 7.9L16.8 9.5L12.1 11.1L10.5 15.8L8.9 11.1L4.2 9.5L8.9 7.9L10.5 3.2Z" />
      <path
        d="M17.8 13.2L18.7 15.8L21.3 16.7L18.7 17.6L17.8 20.2L16.9 17.6L14.3 16.7L16.9 15.8L17.8 13.2Z"
        fillOpacity="0.65"
      />
    </svg>
  );
}
