//! Bittensor v11 `btauth/1` signed HTTP requests (verifier side).
//!
//! Byte-for-byte port of `bittensor.http_auth.build_payload` / `verify` (SDK 11.3.11), so a
//! Rust miner accepts the same validator requests as the Python miner in Bittensor mode:
//!
//! ```text
//! btauth/1\nsr25519\n<METHOD>\n<path?query>\n<sha256(body) hex>\n<nonce_ns>\n<sender ss58>\n<receiver ss58>
//! ```
//!
//! The signature is sr25519 under the Substrate signing context. Only sr25519 senders are
//! accepted (the trusted scheme is pinned here, never taken from `X-Bittensor-Crypto`), the
//! request must be bound to this miner's hotkey, and the nanosecond nonce must be inside the
//! freshness window. Replay is checked by the caller after the signature verifies, so
//! unauthenticated traffic cannot poison the replay cache.

use blake2::{Blake2b512, Digest as _};
use sha2::Sha256;

use crate::protocol::{canonical_evidence_payload, VantageProbeSynapse};

pub const PROTOCOL: &str = "btauth/1";
pub const VERSION: &str = "1";
pub const HEADER_VERSION: &str = "X-Bittensor-Version";
pub const HEADER_HOTKEY: &str = "X-Bittensor-Hotkey";
pub const HEADER_RECEIVER: &str = "X-Bittensor-Receiver";
pub const HEADER_NONCE: &str = "X-Bittensor-Nonce";
pub const HEADER_CRYPTO: &str = "X-Bittensor-Crypto";
pub const HEADER_SIGNATURE: &str = "X-Bittensor-Signature";

/// Same window as Python `subnet.auth.BTAUTH_MAX_AGE_S` and the SDK default.
pub const MAX_AGE_NS: i128 = 10_000_000_000;
/// SDK default forward clock skew.
pub const ALLOWED_SKEW_NS: i128 = 2_000_000_000;

const SR25519_SCHEME: &str = "sr25519";
/// Generic Substrate SS58 prefix (what Bittensor hotkeys use).
pub const SS58_PREFIX_SUBSTRATE: u8 = 42;
const NO_RECEIVER: &str = "-";
const SUBSTRATE_CONTEXT: &[u8] = b"substrate";

/// Why a `btauth/1` request was rejected. Messages never echo the signature or payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtAuthError {
    Malformed(&'static str),
    WrongReceiver,
    Stale,
    BadSignature,
}

impl BtAuthError {
    pub fn detail(&self) -> &'static str {
        match self {
            BtAuthError::Malformed(why) => why,
            BtAuthError::WrongReceiver => "request was signed for a different receiver hotkey",
            BtAuthError::Stale => "btauth nonce outside the freshness window",
            BtAuthError::BadSignature => "invalid signature",
        }
    }
}

/// The authenticated sender of a verified request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtCaller {
    pub hotkey_ss58: String,
    pub nonce_ns: i128,
}

/// The exact bytes that are signed (normative `btauth/1` payload).
pub fn build_payload(
    method: &str,
    path: &str,
    body: &[u8],
    nonce_ns: i128,
    sender_ss58: &str,
    receiver_ss58: Option<&str>,
) -> Vec<u8> {
    let body_hash = hex::encode(Sha256::digest(body));
    let receiver = receiver_ss58
        .filter(|r| !r.is_empty())
        .unwrap_or(NO_RECEIVER);
    [
        PROTOCOL.to_string(),
        SR25519_SCHEME.to_string(),
        method.to_ascii_uppercase(),
        path.to_string(),
        body_hash,
        nonce_ns.to_string(),
        sender_ss58.to_string(),
        receiver.to_string(),
    ]
    .join("\n")
    .into_bytes()
}

/// Decode an SS58 address to its 32-byte public key, verifying the blake2b checksum.
pub fn decode_ss58_pubkey(address: &str) -> Option<[u8; 32]> {
    let raw = bs58::decode(address.trim()).into_vec().ok()?;
    let prefix_len = match raw.first()? {
        0..=63 => 1,
        64..=127 => 2,
        _ => return None,
    };
    if raw.len() != prefix_len + 32 + 2 {
        return None;
    }
    let (data, checksum) = raw.split_at(prefix_len + 32);
    let mut hasher = Blake2b512::new();
    hasher.update(b"SS58PRE");
    hasher.update(data);
    let digest = hasher.finalize();
    if digest[..2] != checksum[..] {
        return None;
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&data[prefix_len..]);
    Some(pk)
}

/// Verify a raw sr25519 signature (Substrate signing context) against an SS58 hotkey.
pub fn verify_sr25519_ss58(message: &[u8], signature: &[u8], ss58: &str) -> bool {
    let Some(pk_bytes) = decode_ss58_pubkey(ss58) else {
        return false;
    };
    let Ok(pk) = schnorrkel::PublicKey::from_bytes(&pk_bytes) else {
        return false;
    };
    let Ok(sig) = schnorrkel::Signature::from_bytes(signature) else {
        return false;
    };
    pk.verify_simple(SUBSTRATE_CONTEXT, message, &sig).is_ok()
}

/// Encode a 32-byte public key as SS58 (single-byte prefix, blake2b checksum).
pub fn encode_ss58(pubkey: &[u8; 32], prefix: u8) -> String {
    let mut data = Vec::with_capacity(35);
    data.push(prefix & 0x3f);
    data.extend_from_slice(pubkey);
    let mut hasher = Blake2b512::new();
    hasher.update(b"SS58PRE");
    hasher.update(&data);
    let digest = hasher.finalize();
    data.extend_from_slice(&digest[..2]);
    bs58::encode(data).into_string()
}

/// sr25519 hotkey signer (Substrate `Pair::from_seed` semantics: mini secret expanded in
/// Ed25519 mode), e.g. from a Bittensor hotkey file's `secretSeed`.
pub struct Sr25519Signer {
    keypair: schnorrkel::Keypair,
    ss58: String,
}

impl std::fmt::Debug for Sr25519Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sr25519Signer")
            .field("ss58", &self.ss58)
            .finish_non_exhaustive()
    }
}

impl Sr25519Signer {
    pub fn from_seed(seed: &[u8; 32]) -> Option<Self> {
        let mini = schnorrkel::MiniSecretKey::from_bytes(seed).ok()?;
        let keypair = mini.expand_to_keypair(schnorrkel::ExpansionMode::Ed25519);
        let ss58 = encode_ss58(&keypair.public.to_bytes(), SS58_PREFIX_SUBSTRATE);
        Some(Self { keypair, ss58 })
    }

    /// Parse a 32-byte seed as hex (optional `0x`).
    pub fn from_seed_hex(raw: &str) -> Result<Self, String> {
        let t = raw.trim();
        let bytes = hex::decode(t.strip_prefix("0x").unwrap_or(t))
            .map_err(|_| "sr25519 seed is not hex".to_string())?;
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| "sr25519 seed must be 32 bytes".to_string())?;
        Self::from_seed(&seed).ok_or_else(|| "invalid sr25519 seed".to_string())
    }

    pub fn ss58(&self) -> &str {
        &self.ss58
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.keypair.public.to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.keypair
            .sign_simple(SUBSTRATE_CONTEXT, message)
            .to_bytes()
    }
}

/// `btauth/1` request headers (client side of `bt.http_auth.sign`, sr25519 only).
pub fn sign_headers(
    signer: &Sr25519Signer,
    method: &str,
    path: &str,
    body: &[u8],
    receiver_ss58: &str,
    nonce_ns: i128,
) -> Vec<(&'static str, String)> {
    let payload = build_payload(
        method,
        path,
        body,
        nonce_ns,
        signer.ss58(),
        Some(receiver_ss58),
    );
    vec![
        (HEADER_VERSION, VERSION.to_string()),
        (HEADER_HOTKEY, signer.ss58().to_string()),
        (HEADER_NONCE, nonce_ns.to_string()),
        (
            HEADER_SIGNATURE,
            format!("0x{}", hex::encode(signer.sign(&payload))),
        ),
        (HEADER_RECEIVER, receiver_ss58.to_string()),
    ]
}

/// Sign a miner response the way the Python miner does in Bittensor mode: sr25519 over
/// `canonical_evidence_payload`, hex signature, `signer_hotkey` = the SS58 hotkey. The Python
/// validator checks it with `verify_sr25519_ss58` pinned to the bound hotkey.
pub fn sign_synapse_sr25519(synapse: &mut VantageProbeSynapse, signer: &Sr25519Signer) -> String {
    if synapse.signer_hotkey.is_none() {
        synapse.signer_hotkey = Some(signer.ss58().to_string());
    }
    let sig = hex::encode(signer.sign(&canonical_evidence_payload(synapse)));
    synapse.sig_scheme = SR25519_SCHEME.to_string();
    synapse.signature = Some(sig.clone());
    sig
}

/// True when the request carries `btauth/1` headers (and should be verified as such).
pub fn has_btauth_headers(get: impl Fn(&str) -> Option<String>) -> bool {
    get(HEADER_VERSION).is_some_and(|v| !v.trim().is_empty())
}

/// Verify a `btauth/1` request. `get` looks up a header case-insensitively.
///
/// Checks, in the SDK order: header shape, sr25519-only scheme, receiver binding to
/// `self_hotkey_ss58`, freshness against `now_ns`, then the signature. The caller must apply
/// its sender allowlist and replay cache afterwards.
pub fn verify_request(
    get: impl Fn(&str) -> Option<String>,
    body: &[u8],
    method: &str,
    path: &str,
    self_hotkey_ss58: &str,
    now_ns: i128,
) -> Result<BtCaller, BtAuthError> {
    if get(HEADER_VERSION).as_deref().map(str::trim) != Some(VERSION) {
        return Err(BtAuthError::Malformed(
            "missing or unsupported X-Bittensor-Version",
        ));
    }
    let sender = get(HEADER_HOTKEY)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or(BtAuthError::Malformed("missing X-Bittensor-Hotkey"))?;
    let nonce_ns: i128 = get(HEADER_NONCE)
        .ok_or(BtAuthError::Malformed("missing X-Bittensor-Nonce"))?
        .trim()
        .parse()
        .map_err(|_| BtAuthError::Malformed("X-Bittensor-Nonce is not a decimal integer"))?;
    let scheme = get(HEADER_CRYPTO).unwrap_or_else(|| SR25519_SCHEME.to_string());
    if !scheme.trim().eq_ignore_ascii_case(SR25519_SCHEME) {
        // Trusted scheme is pinned to sr25519; a header cannot switch it.
        return Err(BtAuthError::BadSignature);
    }
    let raw_sig =
        get(HEADER_SIGNATURE).ok_or(BtAuthError::Malformed("missing X-Bittensor-Signature"))?;
    let sig_hex = raw_sig.trim();
    let signature = hex::decode(sig_hex.strip_prefix("0x").unwrap_or(sig_hex))
        .map_err(|_| BtAuthError::Malformed("X-Bittensor-Signature is not hex"))?;

    let own = self_hotkey_ss58.trim();
    let receiver = get(HEADER_RECEIVER)
        .map(|s| s.trim().to_string())
        .ok_or(BtAuthError::WrongReceiver)?;
    if own.is_empty() || receiver != own {
        return Err(BtAuthError::WrongReceiver);
    }

    if nonce_ns < 0
        || now_ns.saturating_sub(nonce_ns) > MAX_AGE_NS
        || nonce_ns.saturating_sub(now_ns) > ALLOWED_SKEW_NS
    {
        return Err(BtAuthError::Stale);
    }

    let payload = build_payload(method, path, body, nonce_ns, &sender, Some(&receiver));
    if !verify_sr25519_ss58(&payload, &signature, &sender) {
        return Err(BtAuthError::BadSignature);
    }
    Ok(BtCaller {
        hotkey_ss58: sender,
        nonce_ns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    // Golden vector produced by bittensor 11.3.11 `bt.http_auth.sign` with keypairs from
    // `//VantageValidator` and `//VantageMinerA`, and verified by the SDK's own `verify`.
    const VALIDATOR: &str = "5GU1uNGs8oRpyrUvJxPRviBrfm1JqNyPe5Knu71yrn5Rg1iD";
    const MINER_A: &str = "5DtPULECz2hbwsQikKBGC8iF9SfirGFaCwyeweN52CyCVZHd";
    const MINER_B: &str = "5C5UmDUpXK5CrT45NmE8AnoGUz459vrRjmA6TUV3dQaVQqQv";
    const BODY: &str = r#"{"task_id":"t-golden","nonce":"00112233445566778899aabbccddeeff"}"#;
    const NONCE: i128 = 1_765_700_000_000_000_000;
    const SIG: &str = "0x06cc8e873cfd1d2cdcdf5519827908b2f841d94f8d01751bd27d7bcc7d07955b728670d27b72f8e866ecc548c537289a6994f4e7ae6c35df215530d78d5c7589";
    const PAYLOAD: &str = "btauth/1\nsr25519\nPOST\n/probe\n07c3b5d5fa224114ef40f92e49378bb08b6e7e3fe4ef583d6c7f3fa30b67db2d\n1765700000000000000\n5GU1uNGs8oRpyrUvJxPRviBrfm1JqNyPe5Knu71yrn5Rg1iD\n5DtPULECz2hbwsQikKBGC8iF9SfirGFaCwyeweN52CyCVZHd";

    fn golden_headers() -> HashMap<String, String> {
        [
            (HEADER_VERSION, "1"),
            (HEADER_HOTKEY, VALIDATOR),
            (HEADER_NONCE, "1765700000000000000"),
            (HEADER_SIGNATURE, SIG),
            (HEADER_RECEIVER, MINER_A),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect()
    }

    fn getter(h: &HashMap<String, String>) -> impl Fn(&str) -> Option<String> + '_ {
        move |k: &str| h.get(&k.to_ascii_lowercase()).cloned()
    }

    #[test]
    fn payload_matches_sdk_bytes() {
        let p = build_payload(
            "post",
            "/probe",
            BODY.as_bytes(),
            NONCE,
            VALIDATOR,
            Some(MINER_A),
        );
        assert_eq!(String::from_utf8(p).unwrap(), PAYLOAD);
    }

    #[test]
    fn sdk_golden_vector_verifies() {
        let h = golden_headers();
        let caller = verify_request(
            getter(&h),
            BODY.as_bytes(),
            "POST",
            "/probe",
            MINER_A,
            NONCE + 1_000_000_000,
        )
        .expect("golden vector must verify");
        assert_eq!(caller.hotkey_ss58, VALIDATOR);
        assert_eq!(caller.nonce_ns, NONCE);
    }

    #[test]
    fn wrong_receiver_rejected() {
        let h = golden_headers();
        let err = verify_request(
            getter(&h),
            BODY.as_bytes(),
            "POST",
            "/probe",
            MINER_B,
            NONCE,
        )
        .unwrap_err();
        assert_eq!(err, BtAuthError::WrongReceiver);
    }

    #[test]
    fn tampered_body_path_and_stale_nonce_rejected() {
        let h = golden_headers();
        let tampered = BODY.replace("t-golden", "t-forged");
        assert_eq!(
            verify_request(
                getter(&h),
                tampered.as_bytes(),
                "POST",
                "/probe",
                MINER_A,
                NONCE
            ),
            Err(BtAuthError::BadSignature)
        );
        assert_eq!(
            verify_request(
                getter(&h),
                BODY.as_bytes(),
                "POST",
                "/VantageProbeSynapse",
                MINER_A,
                NONCE
            ),
            Err(BtAuthError::BadSignature)
        );
        assert_eq!(
            verify_request(
                getter(&h),
                BODY.as_bytes(),
                "POST",
                "/probe",
                MINER_A,
                NONCE + MAX_AGE_NS + 1
            ),
            Err(BtAuthError::Stale)
        );
        assert_eq!(
            verify_request(
                getter(&h),
                BODY.as_bytes(),
                "POST",
                "/probe",
                MINER_A,
                NONCE - ALLOWED_SKEW_NS - 1
            ),
            Err(BtAuthError::Stale)
        );
    }

    #[test]
    fn seed_derivation_and_sdk_signature_interop() {
        // bittensor 11.3.11: Keypair.create_from_seed(bytes([0x5A] * 32)).
        let signer = Sr25519Signer::from_seed(&[0x5A; 32]).expect("seed");
        assert_eq!(
            signer.ss58(),
            "5FezJRgQestMaqzff7CRcxn3D4SoFWNw3SXLgfq5GX1vKGoX"
        );
        assert_eq!(
            hex::encode(signer.public_key()),
            "9eda665dd261ad54955ad987dbb02c116100953d1f841b81a54912f01f3bc057"
        );
        let sdk_sig = hex::decode("d0109be3673c9f3109dfd826370bae4079e0f2e217ef9497cabb0c35fb3908612e73be9ab59fbbf96441c7201424dff50130256e8b8a92c1a03690d26d7deb8c").unwrap();
        assert!(verify_sr25519_ss58(
            b"vantage-evidence-golden",
            &sdk_sig,
            signer.ss58()
        ));
        let own = signer.sign(b"vantage-evidence-golden");
        assert!(verify_sr25519_ss58(
            b"vantage-evidence-golden",
            &own,
            signer.ss58()
        ));
        assert_eq!(decode_ss58_pubkey(signer.ss58()), Some(signer.public_key()));
    }

    #[test]
    fn rust_signed_headers_round_trip() {
        let signer = Sr25519Signer::from_seed(&[0x11; 32]).expect("seed");
        let headers: HashMap<String, String> = sign_headers(
            &signer,
            "POST",
            "/probe?x=1",
            BODY.as_bytes(),
            MINER_A,
            NONCE,
        )
        .into_iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect();
        let caller = verify_request(
            getter(&headers),
            BODY.as_bytes(),
            "POST",
            "/probe?x=1",
            MINER_A,
            NONCE,
        )
        .expect("round trip");
        assert_eq!(caller.hotkey_ss58, signer.ss58());
    }

    #[test]
    fn synapse_signature_accepts_only_the_bound_sr25519_hotkey() {
        use crate::protocol::{compute_evidence_hash, verify_synapse_signature};
        let signer = Sr25519Signer::from_seed(&[0x11; 32]).expect("seed");
        let other = Sr25519Signer::from_seed(&[0x12; 32]).expect("seed");
        let mut syn = VantageProbeSynapse::new("t1", "live_probe", "https://example.com/");
        syn.signer_hotkey = Some(signer.ss58().to_string());
        syn.evidence_hash = Some(compute_evidence_hash(&syn));
        sign_synapse_sr25519(&mut syn, &signer);
        // The Python miner leaves the scheme at its default.
        syn.sig_scheme = "hmac".to_string();
        let ok = |s: &VantageProbeSynapse, hk: &str| {
            verify_synapse_signature(s, Some(b"secret"), Some(hk), false)
        };
        assert!(ok(&syn, signer.ss58()));
        assert!(!ok(&syn, other.ss58()));
        let mut forged = syn.clone();
        sign_synapse_sr25519(&mut forged, &other);
        assert!(!ok(&forged, signer.ss58()));
        let mut tampered = syn.clone();
        tampered.status_class = "cloaked_malicious".to_string();
        tampered.evidence_hash = Some(compute_evidence_hash(&tampered));
        assert!(!ok(&tampered, signer.ss58()));
    }

    #[test]
    fn non_sr25519_scheme_and_bad_ss58_rejected() {
        let mut h = golden_headers();
        h.insert(HEADER_CRYPTO.to_ascii_lowercase(), "ed25519".into());
        assert_eq!(
            verify_request(
                getter(&h),
                BODY.as_bytes(),
                "POST",
                "/probe",
                MINER_A,
                NONCE
            ),
            Err(BtAuthError::BadSignature)
        );
        assert!(decode_ss58_pubkey(VALIDATOR).is_some());
        let mut corrupted = VALIDATOR.to_string();
        corrupted.replace_range(10..11, if &VALIDATOR[10..11] == "x" { "y" } else { "x" });
        assert!(decode_ss58_pubkey(&corrupted).is_none());
    }
}
