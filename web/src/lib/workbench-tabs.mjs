/**
 * Pure URL tab parser shared between /workbench and Node unit tests.
 */

export const VALID_WORKBENCH_TABS = /** @type {const} */ ([
  "inspector",
  "telemetry",
  "simulator",
  "guard",
]);

/**
 * @param {string | null | undefined} raw
 * @returns {"inspector" | "telemetry" | "simulator" | "guard"}
 */
export function parseWorkbenchTabParam(raw) {
  if (!raw) return "inspector";
  const norm = String(raw).trim().toLowerCase();
  if (norm === "yuma") return "simulator";
  if (norm === "rpc" || norm === "rpc-guard") return "guard";
  if (VALID_WORKBENCH_TABS.includes(/** @type {any} */ (norm))) {
    return /** @type {"inspector" | "telemetry" | "simulator" | "guard"} */ (norm);
  }
  return "inspector";
}
