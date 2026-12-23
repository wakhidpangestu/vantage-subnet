/**
 * What the pre-click guard may say while the subnet gateway is off. Nothing was simulated and no
 * miner opened the page, so the only evidence is the public-list answer from `/v1/check`. It can
 * block a listed site or ask for care. It never calls a site safe.
 */

export const GATEWAY_OFF_NOTE =
  "The subnet gateway gave no answer, so no transaction was simulated.";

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
    reason: `${reason || "The public phishing lists could not be read."} ${GATEWAY_OFF_NOTE}`,
  };
}

/**
 * What `/v1/check` adds to a live `/v1/rpc` answer that blocks nothing. Null when the gateway has a
 * scan of the site, so its own verdict stands.
 *
 * @param {Record<string, unknown> | null} check JSON body of `/v1/check`, or null when it failed.
 * @param {boolean} signs Whether the wallet method signs or sends something.
 * @returns {{ verdict: "BLOCKED" | "REVIEW"; blocked: boolean; reason: string } | null}
 */
export function liveSiteAnswer(check, signs) {
  const verdict = typeof check?.verdict === "string" ? check.verdict : "UNKNOWN_UNSCANNED";
  const reason = typeof check?.reason === "string" ? check.reason : "This site could not be checked.";
  if (verdict === "BLOCKED_PUBLIC_BLOCKLIST") {
    return { verdict: signs ? "BLOCKED" : "REVIEW", blocked: signs, reason };
  }
  if (["UNKNOWN_UNSCANNED", "REVIEW_DISPUTED_LISTING", "CAUTION_LOOKALIKE_DOMAIN"].includes(verdict)) {
    return { verdict: "REVIEW", blocked: false, reason: `Nothing to block in this request. ${reason}` };
  }
  return null;
}
