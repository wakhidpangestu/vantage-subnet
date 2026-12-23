/**
 * Pure contract parsers shared between Next.js runtime and zero-dependency Node tests.
 */

/**
 * @param {unknown} value
 * @returns {string | undefined}
 */
export function pickNonEmptyString(value) {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * @param {unknown} value
 * @returns {number | null}
 */
export function parseFiniteNumber(value) {
  if (value === undefined || value === null || value === "" || typeof value === "boolean") {
    return null;
  }
  const num = Number(value);
  return Number.isFinite(num) ? num : null;
}

/**
 * @param {unknown} raw
 * @param {Record<string, unknown>} topLevel
 */
export function parseRegistryCommitmentContract(raw, topLevel) {
  const obj = raw && typeof raw === "object" ? /** @type {Record<string, unknown>} */ (raw) : null;
  const domainHash =
    pickNonEmptyString(
      obj?.domain_hash ?? obj?.domainHash ?? topLevel.domain_hash ?? topLevel.domainHash,
    ) ?? null;
  const reportId =
    pickNonEmptyString(
      obj?.report_id ?? obj?.reportId ?? topLevel.report_id ?? topLevel.reportId,
    ) ?? null;
  const evidenceHash =
    pickNonEmptyString(
      obj?.evidence_bytes32 ??
        obj?.evidenceBytes32 ??
        obj?.evidence_hash ??
        obj?.evidenceHash,
    ) ?? null;
  const cloakingDeltaBps = parseFiniteNumber(
    obj?.cloaking_delta_bps ?? obj?.cloakingDeltaBps,
  );
  const targetRegion =
    pickNonEmptyString(obj?.target_region ?? obj?.targetRegion) ?? null;
  const rawFlagged = obj?.is_flagged ?? obj?.isFlagged ?? obj?.is_domain_flagged;
  const isFlagged = typeof rawFlagged === "boolean" ? rawFlagged : null;

  if (!domainHash && !reportId && !evidenceHash && cloakingDeltaBps === null && isFlagged === null) {
    return null;
  }
  return {
    domainHash,
    reportId,
    evidenceHash,
    cloakingDeltaBps,
    targetRegion,
    isFlagged,
  };
}

/**
 * @param {string} feedProvenance
 * @param {boolean} anySimulated
 * @returns {"subnet" | "canary" | "demo"}
 */
export function deriveFeedModeFromProvenance(feedProvenance, anySimulated) {
  if (
    anySimulated ||
    feedProvenance === "offline_demo" ||
    feedProvenance === "synthetic_simulation"
  ) {
    return "demo";
  }
  if (feedProvenance === "validator_consensus" || feedProvenance === "onchain_verified") {
    return "subnet";
  }
  return "canary";
}

/**
 * True when a `/v1/rpc` body carries a decision. A body that could not be parsed, or that names
 * neither a block, a pass nor an error, is no answer and must not be shown as a pass.
 *
 * @param {Record<string, unknown>} rpcJson
 */
export function hasRpcGuardDecision(rpcJson) {
  return (
    typeof rpcJson.blocked === "boolean" ||
    typeof rpcJson.allowed === "boolean" ||
    (typeof rpcJson.error === "object" && rpcJson.error !== null)
  );
}

/**
 * @param {Record<string, unknown>} rpcJson
 * @param {Record<string, unknown> | null} checkJson
 */
export function extractLiveRpcGuardFields(rpcJson, checkJson) {
  const rpcErr =
    rpcJson.error && typeof rpcJson.error === "object"
      ? /** @type {Record<string, unknown>} */ (rpcJson.error)
      : null;
  const errData =
    rpcErr?.data && typeof rpcErr.data === "object"
      ? /** @type {Record<string, unknown>} */ (rpcErr.data)
      : {};
  const blocked = rpcJson.blocked === true || rpcErr !== null;
  const reasons = Array.isArray(rpcJson.reasons)
    ? rpcJson.reasons.map((r) => String(r))
    : [];
  const commitment = {
    ...(rpcJson.registry_commitment && typeof rpcJson.registry_commitment === "object"
      ? /** @type {Record<string, unknown>} */ (rpcJson.registry_commitment)
      : {}),
    ...(checkJson?.registry_commitment && typeof checkJson.registry_commitment === "object"
      ? /** @type {Record<string, unknown>} */ (checkJson.registry_commitment)
      : {}),
  };

  const flagged = Boolean(
    checkJson?.blocked ??
      checkJson?.is_flagged ??
      checkJson?.flagged ??
      checkJson?.is_cloaked ??
      errData.is_cloaked ??
      blocked,
  );
  const rawDelta = Number(
    checkJson?.cloaking_delta ?? errData.cloaking_delta ?? (flagged ? 0.94 : 0.0),
  );
  const cloakingDelta = Number.isFinite(rawDelta) ? rawDelta : 0;
  const evidenceHash = String(
    commitment.evidence_bytes32 ??
      checkJson?.evidence_hash ??
      errData.evidence_hash ??
      "--",
  );
  const domainHash = String(
    commitment.domain_hash ?? checkJson?.domain_hash ?? errData.domain_hash ?? "--",
  );
  const rawReport = commitment.report_id ?? checkJson?.report_id ?? errData.report_id;
  const reportId = rawReport ? String(rawReport) : null;
  const verdict =
    typeof rpcJson.verdict === "string" ? rpcJson.verdict : blocked ? "BLOCKED" : "SAFE_PASS";
  const warnings = Array.isArray(rpcJson.warnings)
    ? rpcJson.warnings.map((w) => String(w))
    : [];
  const rawStateDiff = Array.isArray(rpcJson.state_diff)
    ? rpcJson.state_diff.filter((item) => item && typeof item === "object")
    : null;
  const intentMismatch =
    rpcJson.intent_mismatch && typeof rpcJson.intent_mismatch === "object" && !Array.isArray(rpcJson.intent_mismatch)
      ? /** @type {Record<string, unknown>} */ (rpcJson.intent_mismatch)
      : null;
  const simulation =
    rpcJson.simulation && typeof rpcJson.simulation === "object" && !Array.isArray(rpcJson.simulation)
      ? /** @type {Record<string, unknown>} */ (rpcJson.simulation)
      : null;
  const tierExecuted = pickNonEmptyString(rpcJson.tier_executed) ?? null;
  const domainlessFirewall =
    rpcJson.domainless_firewall &&
    typeof rpcJson.domainless_firewall === "object" &&
    !Array.isArray(rpcJson.domainless_firewall)
      ? /** @type {Record<string, unknown>} */ (rpcJson.domainless_firewall)
      : null;
  const engine = pickNonEmptyString(rpcJson.engine ?? checkJson?.engine) ?? null;

  return {
    blocked,
    reasons,
    warnings,
    flagged,
    cloakingDelta,
    evidenceHash,
    domainHash,
    reportId,
    verdict,
    rpcErrorMessage: rpcErr?.message ? String(rpcErr.message) : null,
    rawStateDiff,
    intentMismatch,
    simulation,
    tierExecuted,
    domainlessFirewall,
    engine,
  };
}

/** What to say about a page that looked quiet but that no home miner opened. */
export const NOT_OPENED_BY_MINERS =
  "No miner on a home or mobile network has opened this page, so it is not confirmed safe.";

/**
 * Whether miners on a proven network opened the page, a home or mobile one among them. Cloud servers
 * alone, the gateway's or a miner's, cannot tell a clean site from one that hides from clouds.
 * `/v1/scan` reports the networks. `/v1/check` does not, so there the execution mode decides.
 *
 * @param {Record<string, unknown> | null | undefined} data Body of `/v1/scan` or `/v1/check`.
 * @returns {boolean}
 */
export function minersOpenedPage(data) {
  const mode = data?.execution_mode;
  if (mode !== "validator_consensus" && mode !== "onchain_verified") return false;
  const networks = data?.consensus_slash24_count;
  if (data?.diff?.regional_vantage?.opened_from_home_network === false) return false;
  return networks === undefined || networks === null || Number(networks) >= 1;
}
