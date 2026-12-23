/**
 * Real lines from the repository, shown on the landing page. `tests/portal-claims.test.mjs`
 * compares every line with the file at that line number, so update both together.
 */
export const GATE_EXCERPTS = {
  scan: {
    file: "rust/crates/vantage-services/src/gateway/scan.rs",
    line: 1135,
    lines: [
      { n: 1134, t: "let genuine_div = !signals.is_empty()" },
      { n: 1135, t: "    && cloaking_delta >= CLOAKING_DELTA_THRESHOLD" },
      { n: 1136, t: "    && reg_status < 400" },
      { n: 1137, t: "    && base_status < 400;" },
      { n: 1138, t: "let cloaked = reg_malicious || genuine_div;" },
    ],
  },
  reward: {
    file: "rust/crates/vantage-core/src/reward.rs",
    line: 165,
    lines: [
      { n: 158, t: "pub fn passes_hard_gate(obs: &MinerObservation) -> bool {" },
      { n: 159, t: "    if !obs.evidence_valid || !obs.canary_passed {" },
      { n: 160, t: "        return false;" },
      { n: 165, t: "    if !obs.geo_score.is_finite() || obs.geo_score < GEO_GATE_THRESHOLD {" },
      { n: 166, t: "        return false;" },
    ],
  },
  guard: {
    file: "rust/crates/vantage-services/src/gateway/guard.rs",
    line: 2448,
    lines: [
      { n: 2440, t: "if !reasons.is_empty() {" },
      { n: 2441, t: "    return Ok(Json(json!({" },
      { n: 2445, t: "        \"blocked\": true," },
      { n: 2446, t: "        \"verdict\": \"BLOCKED\"," },
      { n: 2448, t: "            \"code\": -32000," },
    ],
  },
  rtt: {
    file: "rust/crates/vantage-core/src/geo_rtt.rs",
    line: 177,
    lines: [
      { n: 169, t: "let min_physical_rtt_ms =" },
      { n: 170, t: "    round_3((2.0 * (d_km - claimed.radius_km).max(0.0)) / C_FIBER_KM_PER_MS);" },
      { n: 172, t: "    (2.0 * (d_km + claimed.radius_km) * FIBER_MEANDER_FACTOR) / C_FIBER_KM_PER_MS" },
      { n: 173, t: "        + RESIDENTIAL_JITTER_BUDGET_MS," },
      { n: 177, t: "if observed_rtt_ms < min_physical_rtt_ms * SUPERLUMINAL_TOLERANCE {" },
    ],
  },
  registry: {
    file: "contracts/src/VantageThreatRegistry.sol",
    line: 905,
    lines: [
      { n: 883, t: "function verifyThreat(" },
      { n: 892, t: "    bytes32 root = rec.root;" },
      { n: 893, t: "    if (root == bytes32(0) || rec.revoked || proof.length > MAX_MERKLE_PROOF_DEPTH) {" },
      { n: 894, t: "        return false;" },
      { n: 905, t: "    return computed == root;" },
    ],
  },
};
