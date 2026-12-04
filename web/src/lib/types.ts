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
  asnTier: "datacenter" | "residential" | "mobile";
  asnLabel: string;
  httpStatus: number;
  statusLabel: string;
  latencyMs: number;
  domHash: string;
  pageTitle: string;
  walletMocked: boolean;
  renderedSummary: string;
  domSnippet: string;
  selectors: DecodedSelector[];
  resolvedTargetIp?: string;
  probeTimestampUtc?: string;
  tlsCertSha256?: string;
}

export interface ScanVerdict {
  targetUrl: string;
  verdict: "CLOAKED_DRAINER" | "CLEAN_CONSISTENT" | "WAF_CHALLENGE";
  cloakingDelta: number;
  confidence: number;
  consensusSlash24Count: number;
  evidenceHash: string;
  challengeNonce: string;
  registryTxHash: string;
  probeSource?: string;
  verdictDisclaimer?: string;
  baseline: VantageSideSnapshot;
  regional: VantageSideSnapshot;
  mode: ApiMode;
  checkedAt: string;
}

export interface MinerTelemetryRow {
  uid: number;
  label: string;
  region: string;
  asnTier: "residential" | "mobile" | "datacenter" | "unobserved";
  tierMultiplier: number;
  ipPrefixHash: string;
  hardGatePassed: boolean;
  hardGateReason: string;
  canaryPassed: boolean;
  sybilFactor: number;
  latencyMs: number | null;
  correctness: number | null;
  geoScore: number | null;
  yumaWeight: number;
  statusClass: "ok" | "waf_blocked" | "canary_slashed";
}

export interface RegionCoverageStat {
  region: string;
  activeMiners: number;
  distinctSlash24: number;
  medianLatencyMs: number;
  drainersCaught24h: number;
}

export interface TelemetryPayload {
  netuid: number;
  epoch: number;
  globalCooldownSec: number;
  canaryRatioPct: number;
  miners: MinerTelemetryRow[];
  regions: RegionCoverageStat[];
  mode: ApiMode;
  executionMode?: TelemetryExecutionMode;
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
  distinctSlash24: number;
  detectedAgo: string;
  anchoredOnChain: boolean;
  isSimulated?: boolean;
}

export interface FeedPayload {
  items: ThreatFeedItem[];
  mode: ApiMode;
}
