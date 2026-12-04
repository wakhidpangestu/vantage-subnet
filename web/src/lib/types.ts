export type ApiMode = "subnet" | "canary" | "demo";

export type TelemetryExecutionMode =
  | "onchain_verified"
  | "local_validator_weight_submitted"
  | "persisted_local_validator"
  | "synthetic_cohort"
  | "offline_demo";

export type VantageRegion = "APAC-ID" | "APAC-SG" | "LATAM-BR" | "EU-DE";

export interface VantagePreset {
  id: string;
  label: string;
  url: string;
  region: VantageRegion;
  tag: string;
}

export interface DecodedSelector {
  selector: string;
  signature: string;
  risk: "critical" | "high" | "medium";
  note: string;
}

export interface VantageSideSnapshot {
  profile: string;
  region: string;
  asnTier: "datacenter" | "residential" | "mobile" | "unobserved";
  asnLabel: string | null;
  httpStatus: number;
  statusLabel: string;
  latencyMs: number | null;
  domHash: string;
  pageTitle: string;
  walletMocked: boolean;
  renderedSummary: string;
  domSnippet: string;
  selectors: DecodedSelector[];
  resolvedTargetIp?: string;
  probeTimestampUtc?: string;
  tlsCertSha256?: string;
  dnsAnswers?: string[];
}

export interface ScanVerdict {
  targetUrl: string;
  verdict: "CLOAKED_DRAINER" | "CLEAN_CONSISTENT" | "WAF_CHALLENGE";
  cloakingDelta: number;
  confidence: number;
  consensusSlash24Count: number | null;
  evidenceHash: string;
  challengeNonce: string | null;
  registryTxHash: string;
  probeSource?: string;
  executionMode?: string;
  isSimulated?: boolean;
  verdictDisclaimer?: string;
  baseline: VantageSideSnapshot;
  regional: VantageSideSnapshot;
  mode: ApiMode;
  checkedAt: string;
}

export interface NetworkWitness {
  egressVerifiedSigned: boolean;
  egressBindingBasis: string | null;
  axonMatchesEgress: boolean | null;
  axonObservedIp: string | null;
  externalWitnessEgressIp: string | null;
  probeTimestampUtc: string | null;
  resolvedTargetIp: string | null;
  dnsAnswers: string[];
  tlsCertSha256: string | null;
  sandboxMode: string | null;
}

export interface MinerTelemetryRow {
  uid: number;
  label: string;
  region: string;
  asnTier: "residential" | "mobile" | "datacenter" | "unobserved";
  tierMultiplier: number | null;
  ipPrefixHash: string;
  hardGatePassed: boolean | null;
  hardGateReason: string;
  canaryPassed: boolean | null;
  sybilFactor: number | null;
  latencyMs: number | null;
  correctness: number | null;
  geoScore: number | null;
  yumaWeight: number;
  statusClass: "ok" | "waf_blocked" | "canary_slashed" | "unobserved";
  networkWitness?: NetworkWitness | null;
}

export interface RegionCoverageStat {
  region: string;
  activeMiners: number;
  distinctSlash24: number;
  medianLatencyMs: number | null;
  cloakedObserved: number;
}

export interface ValidatorRuntimeSummary {
  netuid: number | null;
  blockNumber: number | null;
  epoch: number | null;
  network: string | null;
  unverifiedRpcClaims: boolean;
}

export interface TelemetryPayload {
  netuid: number | null;
  epoch: number | null;
  blockNumber: number | null;
  globalCooldownSec: number | null;
  canaryRatioPct: number | null;
  miners: MinerTelemetryRow[];
  regions: RegionCoverageStat[];
  mode: ApiMode;
  executionMode?: TelemetryExecutionMode;
  chainVerificationStatus?: string;
  validatorRuntime?: ValidatorRuntimeSummary | null;
  onchainConfirmed?: boolean;
  chainSynced?: boolean;
  simulatedScanCount?: number;
}

export interface ThreatFeedItem {
  id: string;
  domain: string;
  targetRegion: VantageRegion;
  cloakingDelta: number;
  primarySelector: string;
  evidenceHash: string;
  distinctSlash24: number | null;
  scanCount: number | null;
  detectedAgo: string;
  anchoredOnChain: boolean;
  isSimulated?: boolean;
}

export interface FeedPayload {
  items: ThreatFeedItem[];
  mode: ApiMode;
  isOfflineFallback?: boolean;
  feedProvenance?: string;
}
