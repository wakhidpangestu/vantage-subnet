/**
 * What the pre-click guard may say while the subnet gateway is off. Nothing was simulated and no
 * miner opened the page, so the only evidence is the public-list answer from `/v1/check`. It can
 * block a listed site or ask for care. It never says "safe".
 */

export const GATEWAY_OFF_NOTE =
  "The subnet gateway is off until 5 Jan 2027, so no transaction was simulated and no miner opened the page.";

/**
 * @param {Record<string, unknown> | null} check JSON body of `/v1/check`, or null when it failed.
 * @param {boolean} signs Whether the wallet method signs or sends something.
 * @returns {{ verdict: "BLOCKED" | "REVIEW" | "NOT_CHECKED"; blocked: boolean; flagged: boolean; reason: string }}
 */
export function offlineGuardAnswer(check, signs) {
  const verdict = typeof check?.verdict === "string" ? check.verdict : "";
  const reason = typeof check?.reason === "string" ? check.reason : "";
  if (verdict === "BLOCKED_PUBLIC_BLOCKLIST") {
    return { verdict: signs ? "BLOCKED" : "REVIEW", blocked: signs, flagged: true, reason };
  }
  if (verdict === "REVIEW_DISPUTED_LISTING" || verdict === "CAUTION_LOOKALIKE_DOMAIN") {
    return { verdict: "REVIEW", blocked: false, flagged: false, reason: `${reason} ${GATEWAY_OFF_NOTE}` };
  }
  return {
    verdict: "NOT_CHECKED",
    blocked: false,
    flagged: false,
    reason: verdict
      ? `Not on either public phishing list. ${GATEWAY_OFF_NOTE}`
      : `The public phishing lists could not be read. ${GATEWAY_OFF_NOTE}`,
  };
}
