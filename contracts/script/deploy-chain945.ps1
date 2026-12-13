<#
.SYNOPSIS
  Deploy the hardened VantageThreatRegistry to Bittensor EVM (chain 945 testnet by default).

.DESCRIPTION
  Uses `forge create` and `cast send` instead of `forge script`: Subtensor EVM blocks carry no
  mixHash, so forge's local fork simulation fails with "prevrandao not set".

  The private key never touches this script. Import it once into an encrypted Foundry keystore
  (you type the key and a password yourself):

      cast wallet import vantage-deployer --interactive

  Steps: preflight (chain id, balance, nonce, predicted address) -> deploy -> setAttester for
  each validator -> optional enableQuorumGovernance / setGenesisEpoch / setGuardian -> read back.

.EXAMPLE
  ./script/deploy-chain945.ps1 -Validators 0x618505bD733aBb61F8144F66FebbB5c306940471
#>
param(
    [string]$RpcUrl = "https://test.chain.opentensor.ai",
    [int]$ExpectedChainId = 945,
    [string]$Account = "vantage-deployer",
    # Extra signer flags for forge/cast, e.g. @("--keystore", "path", "--password-file", "pw.txt").
    # When set, -Account is ignored.
    [string[]]$SignerArgs = @(),
    [Parameter(Mandatory = $true)][string[]]$Validators,
    [int]$QuorumThreshold = 0,
    [long]$GenesisEpoch = 0,
    [string]$Guardian = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

function Invoke-Tool([string]$exe, [string[]]$toolArgs) {
    $out = & $exe @toolArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw "$exe $($toolArgs[0]) failed:`n$out" }
    return ($out | Out-String).Trim()
}

function Get-FirstToken([string]$text) { return ($text -split '\s+')[0] }

if ($SignerArgs.Count -eq 0) { $SignerArgs = @("--account", $Account) }
if ($QuorumThreshold -eq 1 -or $QuorumThreshold -lt 0) { throw "QuorumThreshold must be 0 (single attester) or >= 2" }
if ($QuorumThreshold -ge 2 -and $Validators.Count -lt $QuorumThreshold) {
    throw "QuorumThreshold $QuorumThreshold needs at least that many validators (got $($Validators.Count))"
}
foreach ($v in $Validators) { if ($v -notmatch '^0x[0-9a-fA-F]{40}$') { throw "Not an EVM address: $v" } }

# ---------- preflight ----------
$chainId = [int](Invoke-Tool cast @("chain-id", "--rpc-url", $RpcUrl))
if ($chainId -ne $ExpectedChainId) { throw "RPC chain id $chainId, expected $ExpectedChainId" }
$sender = Invoke-Tool cast (@("wallet", "address") + $SignerArgs)
$balance = Invoke-Tool cast @("balance", $sender, "--rpc-url", $RpcUrl, "--ether")
$nonce = [int](Invoke-Tool cast @("nonce", $sender, "--rpc-url", $RpcUrl))
$predicted = Get-FirstToken ((Invoke-Tool cast @("compute-address", $sender, "--nonce", "$nonce")) -replace '^Computed Address:\s*', '')
Write-Host "chain      : $chainId ($RpcUrl)"
Write-Host "deployer   : $sender  balance $balance  nonce $nonce"
Write-Host "predicted  : $predicted"
Write-Host "validators : $($Validators -join ', ')  threshold $QuorumThreshold  genesis $GenesisEpoch"
if ([double]$balance -lt 0.06) { throw "Deployer balance $balance is below the ~0.06 TAO this deploy needs" }
if ($DryRun) { Write-Host "Dry run only; nothing sent."; exit 0 }

$common = @("--rpc-url", $RpcUrl, "--legacy") + $SignerArgs

# ---------- deploy ----------
$created = Invoke-Tool forge (@("create", "src/VantageThreatRegistry.sol:VantageThreatRegistry", "--broadcast", "--json") + $common)
$mAddr = [regex]::Match($created, '"deployedTo"\s*:\s*"(0x[0-9a-fA-F]{40})"')
$mTx = [regex]::Match($created, '"transactionHash"\s*:\s*"(0x[0-9a-fA-F]{64})"')
if (-not $mAddr.Success) { throw "Could not read deployedTo from forge output:`n$created" }
$registry = $mAddr.Groups[1].Value
Write-Host "deployed   : $registry  tx $($mTx.Groups[1].Value)"
if ($registry.ToLower() -ne $predicted.ToLower()) { Write-Warning "Deployed address differs from prediction (another tx landed first)" }

# ---------- configure ----------
foreach ($v in $Validators) {
    Invoke-Tool cast (@("send", $registry, "setAttester(address,bool)", $v, "true") + $common) | Out-Null
    Write-Host "attester   : $v"
}
if ($GenesisEpoch -gt 0) {
    Invoke-Tool cast (@("send", $registry, "setGenesisEpoch(uint64)", "$GenesisEpoch") + $common) | Out-Null
    Write-Host "genesis    : $GenesisEpoch"
}
if ($Guardian -ne "") {
    Invoke-Tool cast (@("send", $registry, "setGuardian(address)", $Guardian) + $common) | Out-Null
    Write-Host "guardian   : $Guardian"
}
if ($QuorumThreshold -ge 2) {
    Invoke-Tool cast (@("send", $registry, "enableQuorumGovernance(uint16)", "$QuorumThreshold") + $common) | Out-Null
    Write-Host "quorum     : $QuorumThreshold-of-$($Validators.Count), quorum governance on"
}

# ---------- read back ----------
$read = [ordered]@{}
foreach ($sig in @("owner()(address)", "attesterCount()(uint256)", "quorumThreshold()(uint16)",
                   "strictQuorumOnly()(bool)", "latestEpoch()(uint64)", "epochsStarted()(bool)",
                   "MAX_EPOCH_GAP()(uint64)", "domainSeparator()(bytes32)")) {
    $read[$sig] = Get-FirstToken (Invoke-Tool cast @("call", $registry, $sig, "--rpc-url", $RpcUrl))
}
$read.GetEnumerator() | ForEach-Object { Write-Host ("{0,-28} {1}" -f $_.Key, $_.Value) }
if ([int]$read["attesterCount()(uint256)"] -ne $Validators.Count) { throw "attesterCount mismatch" }
if ($read["MAX_EPOCH_GAP()(uint64)"] -ne "256") { throw "Unexpected MAX_EPOCH_GAP; is this the hardened build?" }
Write-Host "`nDONE. New registry: $registry"
