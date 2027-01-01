/**
 * Pure URL tab parser shared between /workbench and Node unit tests.
 */

export const VALID_WORKBENCH_TABS = /** @type {const} */ ([
  "inspector",
  "sandbox",
  "telemetry",
  "simulator",
  "guard",
]);

/**
 * @param {string | null | undefined} raw
 * @returns {"inspector" | "sandbox" | "telemetry" | "simulator" | "guard"}
 */
export function parseWorkbenchTabParam(raw) {
  if (!raw) return "inspector";
  const norm = String(raw).trim().toLowerCase();
  if (norm === "yuma") return "simulator";
  if (norm === "rpc" || norm === "rpc-guard") return "guard";
  if (norm === "jsbox" || norm === "payload" || norm === "payload-sandbox") return "sandbox";
  if (VALID_WORKBENCH_TABS.includes(/** @type {any} */ (norm))) {
    return /** @type {"inspector" | "sandbox" | "telemetry" | "simulator" | "guard"} */ (norm);
  }
  return "inspector";
}
