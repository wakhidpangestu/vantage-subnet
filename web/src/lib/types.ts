export type ApiMode = "subnet" | "canary" | "demo";

export type TelemetryExecutionMode =
  | "onchain_verified"
  | "validator_consensus"
  | "local_validator_weight_submitted"
  | "persisted_local_validator"
  | "live_finney_rpc"
  | "strict_disabled"
  | "synthetic_cohort"
  | "offline_demo";

export type VantageRegion =
  | "APAC-ID"
  | "APAC-SG"
  | "APAC-VN"
  | "EU-DE"
  | "EU-GB"
  | "US-DC"
  | "US-EAST"
  | "LATAM-BR";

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
  structuralDomHash?: string;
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

export interface ScanMeteringInfo {
  keyLabel: string | null;
  authMode: string | null;
  billingStatus: string | null;
  creditsCharged: number | null;
  creditsUsed: number | null;
  creditsRemaining: number | null;
}

export interface RegistryCommitmentInfo {
  domainHash: string | null;
  reportId: string | null;
  evidenceHash: string | null;
  cloakingDeltaBps: number | null;
  targetRegion: string | null;
  isFlagged?: boolean | null;
}

export interface LiveStateDiffItem {
  asset: string;
  delta_display: string;
  recipient_or_spender: string | null;
  is_unlimited: boolean;
  risk_level: string;
  storage_slot: string | null;
}

export interface LiveIntentMismatch {
  detected: boolean;
  claimed_intent?: string | null;
  actual_vector?: string | null;
  summary?: string | null;
  severity?: string | null;
}

export interface LiveDomainlessFirewall {
  address_poisoning_detected: boolean;
  matched_counterparty?: string | null;
  [key: string]: unknown;
}

export interface StateDiffPreview {
  engine: string;
  claimedUiIntent: string;
  simulatedDelta: string;
  mismatchSeverity: "CRITICAL_MISMATCH" | "VERIFIED_MATCH";
  assetSymbol: string;
  targetContract: string;
  spenderOrAuthority: string | null;
  source?: "live_gateway";
}

export interface ZkTlsWitnessMetadata {
  presentationFile: string;
  presentationBytes: number;
  presentationCommitment: string;
  witnessRegion: VantageRegion;
  residentialAsn: string;
  pbqcRttMs: number;
  pbqcFiberBoundMs: number;
  pqcInterNodeSig: string;
}

export interface JudgeUxCopy {
  verdictHeadline: string;
  verdictDetail: string;
  leftSubtitle: string;
  leftSummary: string;
  leftWalletPrompt: string;
  rightSubtitle: string;
  rightSummary: string;
  rightWalletPrompt: string;
}

export interface DeterministicSimSummary {
  engine: string;
  chain: "EVM" | "Solana";
  verdict: "BLOCK" | "WARN" | "ALLOW";
  blocked: boolean;
  badgeLabel: string;
  deltaDisplay: string;
  claimedIntent: string;
}

export interface ScanVerdict {
  targetUrl: string;
  verdict: "CLOAKED_DRAINER" | "PHISHING_RISK" | "CLEAN_CONSISTENT" | "NOT_CONFIRMED" | "WAF_CHALLENGE";
  statusClass?: string;
  cloakingDelta: number;
  confidence: number;
  consensusSlash24Count: number | null;
  evidenceHash: string;
  challengeNonce: string | null;
  registryTxHash: string;
  cached?: boolean;
  strippedParams?: string[];
  creditsRemaining?: number | null;
  metering?: ScanMeteringInfo | null;
  registryCommitment?: RegistryCommitmentInfo | null;
  stateDiff?: StateDiffPreview | null;
  deterministicSim?: DeterministicSimSummary | null;
  judgeUx?: JudgeUxCopy | null;
  zkTlsWitness?: ZkTlsWitnessMetadata | null;
  probeSource?: string;
  executionMode?: string;
  engine?: string;
  isSimulated?: boolean;
  verdictDisclaimer?: string;
  residentialComparison?: {
    requested: boolean;
    relayConfigured?: boolean;
    residentialMinersUsed?: number;
    datacenterMinersUsed?: number;
    comparedFromHomeNetwork?: boolean;
    cloakingDelta?: number;
    status?: string;
  } | null;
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
  regionClaimStatus?: string;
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
  emaScore?: number | null;
  yumaWeight: number;
  statusClass: "ok" | "waf_blocked" | "canary_slashed" | "offline" | "unobserved";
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
  canaryRatioPct?: number | null;
  network: string | null;
  unverifiedRpcClaims: boolean;
}

export interface TelemetryPayload {
  netuid: number | null;
  epoch: number | null;
  blockNumber: number | null;
  globalCooldownSec: number | null;
  canaryRatioPct: number | null;
  totalApiCreditsUsed?: number | null;
  miners: MinerTelemetryRow[];
  regions: RegionCoverageStat[];
  mode: ApiMode;
  executionMode?: TelemetryExecutionMode;
  engine?: string;
  chainVerificationStatus?: string;
  validatorRuntime?: ValidatorRuntimeSummary | null;
  onchainConfirmed?: boolean;
  chainSynced?: boolean;
  simulatedScanCount?: number;
  errorDetail?: string | null;
}

export interface ThreatFeedItem {
  id: string;
  domain: string;
  sanitizedUrl?: string;
  targetRegion: VantageRegion;
  cloakingDelta: number;
  primarySelector: string;
  evidenceHash: string;
  fullEvidenceHash?: string;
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
  isStrictDisabled?: boolean;
  errorDetail?: string | null;
  feedProvenance?: string;
}

export interface ExternalProbeTarget {
  url: string;
  region: VantageRegion;
  nonce: number;
}
