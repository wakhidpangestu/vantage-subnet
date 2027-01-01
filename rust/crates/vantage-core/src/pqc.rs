//! Hybrid post-quantum signatures combining Ed25519 (classical) and
//! NIST FIPS 204 ML-DSA-65 (pure safe Rust lattice signature).

use std::fmt;

use ed25519_dalek::{Signature as EdSignature, Signer as EdSigner, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VantageError};
use crate::protocol::sha256_hex;

pub const CTX_WITNESS_V1: &[u8] = b"vantage.egress_witness.v1";
pub const CTX_EVIDENCE_V1: &[u8] = b"vantage.probe_evidence.v1";
pub const HYBRID_SIG_SCHEME: &str = "hybrid-ed25519-mldsa65";
pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;

/// Request bundle for verifying a hybrid Ed25519 + ML-DSA-65 signature over a hex message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridVerifyRequest {
    pub pubkey: HybridPublicKey,
    pub msg_hex: String,
    #[serde(default = "default_witness_ctx")]
    pub ctx: String,
    pub signature: HybridSignature,
}

fn default_witness_ctx() -> String {
    String::from_utf8_lossy(CTX_WITNESS_V1).into_owned()
}

/// Fail-closed verification of a serialized [`HybridVerifyRequest`].
pub fn verify_hybrid_request(req: &HybridVerifyRequest) -> bool {
    let raw_hex = req.msg_hex.trim();
    let clean_hex = raw_hex
        .strip_prefix("0x")
        .or_else(|| raw_hex.strip_prefix("0X"))
        .unwrap_or(raw_hex);
    let Ok(msg) = hex::decode(clean_hex) else {
        return false;
    };
    verify_hybrid(&req.pubkey, &msg, req.ctx.as_bytes(), &req.signature)
}

/// Public identity and serialized classical + post-quantum verifying keys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridPublicKey {
    pub key_id: String,
    pub ed25519_pk_hex: String,
    pub mldsa65_pk_hex: String,
}

/// Paired Ed25519 and ML-DSA-65 signatures bound to a domain-separated context.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridSignature {
    pub ed25519_sig_hex: String,
    pub mldsa65_sig_hex: String,
}

/// Hybrid signing keypair holding both Ed25519 and ML-DSA-65 secret material.
#[derive(Clone)]
pub struct HybridKeypair {
    ed_sk: SigningKey,
    mldsa_sk: ml_dsa_65::PrivateKey,
    mldsa_pk: ml_dsa_65::PublicKey,
}

impl fmt::Debug for HybridKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeypair")
            .field("key_id", &self.public_key().key_id)
            .finish_non_exhaustive()
    }
}

fn domain_bind_ed25519_msg(msg: &[u8], ctx: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update((ctx.len() as u64).to_be_bytes());
    hasher.update(ctx);
    hasher.update(msg);
    hasher.finalize().into()
}

fn derive_seed(domain: &[u8], root_seed: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(root_seed);
    hasher.finalize().into()
}

fn compute_key_id(ed_pk: &[u8; 32], mldsa_pk: &[u8; ml_dsa_65::PK_LEN]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ed_pk);
    hasher.update(mldsa_pk);
    let digest = hex::encode(hasher.finalize());
    digest[..16].to_string()
}

impl HybridKeypair {
    /// Generate a fresh hybrid keypair from the OS cryptographic RNG.
    pub fn generate() -> Self {
        Self::try_generate().expect("OS CSPRNG available for hybrid PQC keygen")
    }

    /// Fallible variant of [`HybridKeypair::generate`].
    pub fn try_generate() -> Result<Self> {
        let ed_sk = SigningKey::generate(&mut OsRng);
        let (mldsa_pk, mldsa_sk) = ml_dsa_65::try_keygen()
            .map_err(|e| VantageError::Auth(format!("ML-DSA-65 keygen failed: {e}")))?;
        Ok(Self {
            ed_sk,
            mldsa_sk,
            mldsa_pk,
        })
    }

    /// Deterministically derive independent Ed25519 and ML-DSA-65 keypairs from a 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let ed_seed = derive_seed(b"vantage.pqc.ed25519.v1", &seed);
        let mldsa_seed = derive_seed(b"vantage.pqc.mldsa65.v1", &seed);
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let (mldsa_pk, mldsa_sk) = ml_dsa_65::KG::keygen_from_seed(&mldsa_seed);
        Self {
            ed_sk,
            mldsa_sk,
            mldsa_pk,
        }
    }

    /// Parse a 32-byte hex seed (optional `0x` prefix) into a deterministic [`HybridKeypair`].
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self> {
        let trimmed = seed_hex.trim();
        let raw_hex = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let decoded = hex::decode(raw_hex)
            .map_err(|_| VantageError::Validation("Invalid PQC seed hex".to_string()))?;
        let seed: [u8; 32] = decoded
            .try_into()
            .map_err(|_| VantageError::Validation("PQC seed must be 32 bytes".to_string()))?;
        Ok(Self::from_seed(seed))
    }

    /// Return the serialized public key bundle with deterministic `key_id`.
    pub fn public_key(&self) -> HybridPublicKey {
        let ed_bytes = self.ed_sk.verifying_key().to_bytes();
        let mldsa_bytes = self.mldsa_pk.clone().into_bytes();
        HybridPublicKey {
            key_id: compute_key_id(&ed_bytes, &mldsa_bytes),
            ed25519_pk_hex: hex::encode(ed_bytes),
            mldsa65_pk_hex: hex::encode(mldsa_bytes),
        }
    }

    /// Return the Ed25519 hotkey identifier formatted as `ed25519:<64-hex>`.
    pub fn ed25519_hotkey(&self) -> String {
        format!(
            "ed25519:{}",
            hex::encode(self.ed_sk.verifying_key().to_bytes())
        )
    }

    /// Sign `msg` directly with the Ed25519 key and return hex-encoded 64-byte signature.
    pub fn sign_raw_ed25519_hex(&self, msg: &[u8]) -> String {
        hex::encode(self.ed_sk.sign(msg).to_bytes())
    }

    /// Sign `msg` under domain-separation `ctx` using both Ed25519 and ML-DSA-65.
    pub fn sign_hybrid(&self, msg: &[u8], ctx: &[u8]) -> HybridSignature {
        self.try_sign_hybrid(msg, ctx)
            .expect("valid FIPS 204 context (<=255 bytes) and OS RNG")
    }

    /// Fallible hybrid signature generation.
    pub fn try_sign_hybrid(&self, msg: &[u8], ctx: &[u8]) -> Result<HybridSignature> {
        if ctx.len() > 255 {
            return Err(VantageError::Validation(
                "FIPS 204 ML-DSA context must be <= 255 bytes".to_string(),
            ));
        }
        let ed_digest = domain_bind_ed25519_msg(msg, ctx);
        let ed_sig = self.ed_sk.sign(&ed_digest);
        let mldsa_sig = self
            .mldsa_sk
            .try_sign(msg, ctx)
            .map_err(|e| VantageError::Auth(format!("ML-DSA-65 sign failed: {e}")))?;
        Ok(HybridSignature {
            ed25519_sig_hex: hex::encode(ed_sig.to_bytes()),
            mldsa65_sig_hex: hex::encode(mldsa_sig),
        })
    }

    /// Deterministic hybrid signature (for reproducible tests/KATs).
    pub fn try_sign_hybrid_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<HybridSignature> {
        if ctx.len() > 255 {
            return Err(VantageError::Validation(
                "FIPS 204 ML-DSA context must be <= 255 bytes".to_string(),
            ));
        }
        let ed_digest = domain_bind_ed25519_msg(msg, ctx);
        let ed_sig = self.ed_sk.sign(&ed_digest);
        let rnd_hex = sha256_hex(&ed_digest);
        let mut rnd = [0u8; 32];
        if let Ok(bytes) = hex::decode(&rnd_hex) {
            if bytes.len() == 32 {
                rnd.copy_from_slice(&bytes);
            }
        }
        let mldsa_sig = self
            .mldsa_sk
            .try_sign_with_seed(&rnd, msg, ctx)
            .map_err(|e| VantageError::Auth(format!("ML-DSA-65 sign failed: {e}")))?;
        Ok(HybridSignature {
            ed25519_sig_hex: hex::encode(ed_sig.to_bytes()),
            mldsa65_sig_hex: hex::encode(mldsa_sig),
        })
    }
}

fn decode_fixed<const N: usize>(hex_str: &str) -> Option<[u8; N]> {
    let trimmed = hex_str.trim();
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if raw.len() != N * 2 {
        return None;
    }
    let bytes = hex::decode(raw).ok()?;
    bytes.try_into().ok()
}

/// Parse an Ed25519 hotkey string (`ed25519:<64-hex>`, case-insensitive, or raw 64-hex).
pub fn parse_ed25519_hotkey(hotkey: &str) -> Option<[u8; 32]> {
    let trimmed = hotkey.trim();
    let raw = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("ed25519:") {
        &trimmed[8..]
    } else {
        trimmed
    };
    if raw.len() != 64 {
        return None;
    }
    let bytes = hex::decode(raw).ok()?;
    bytes.try_into().ok()
}

/// Verify a raw Ed25519 signature strictly using hex-encoded public key and signature.
pub fn verify_ed25519_pk_hex(pk_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let Some(pk_bytes) = decode_fixed::<32>(pk_hex) else {
        return false;
    };
    let Some(sig_bytes) = decode_fixed::<64>(sig_hex) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
        return false;
    };
    let sig = EdSignature::from_bytes(&sig_bytes);
    vk.verify_strict(msg, &sig).is_ok()
}

/// Fail-closed hybrid verification: returns `true` ONLY when BOTH Ed25519
/// (strict) and NIST FIPS 204 ML-DSA-65 verify against `msg` and `ctx`.
pub fn verify_hybrid(pk: &HybridPublicKey, msg: &[u8], ctx: &[u8], sig: &HybridSignature) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    let Some(ed_pk_bytes) = decode_fixed::<32>(&pk.ed25519_pk_hex) else {
        return false;
    };
    let Some(mldsa_pk_bytes) = decode_fixed::<{ ml_dsa_65::PK_LEN }>(&pk.mldsa65_pk_hex) else {
        return false;
    };
    if !pk.key_id.is_empty() && pk.key_id != compute_key_id(&ed_pk_bytes, &mldsa_pk_bytes) {
        return false;
    }
    let Some(ed_sig_bytes) = decode_fixed::<64>(&sig.ed25519_sig_hex) else {
        return false;
    };
    let Some(mldsa_sig_bytes) = decode_fixed::<{ ml_dsa_65::SIG_LEN }>(&sig.mldsa65_sig_hex) else {
        return false;
    };

    let Ok(ed_vk) = VerifyingKey::from_bytes(&ed_pk_bytes) else {
        return false;
    };
    let ed_sig = EdSignature::from_bytes(&ed_sig_bytes);
    let ed_digest = domain_bind_ed25519_msg(msg, ctx);
    if ed_vk.verify_strict(&ed_digest, &ed_sig).is_err() {
        return false;
    }

    let Ok(mldsa_pk) = ml_dsa_65::PublicKey::try_from_bytes(mldsa_pk_bytes) else {
        return false;
    };
    mldsa_pk.verify(msg, &mldsa_sig_bytes, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flip_first_hex_nibble(hex_s: &str) -> String {
        let mut chars: Vec<char> = hex_s.chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        chars.into_iter().collect()
    }

    #[test]
    fn test_hybrid_pqc_sign_verify_and_tamper_rejection() {
        let kp = HybridKeypair::from_seed([0x42u8; 32]);
        let kp_same = HybridKeypair::from_seed([0x42u8; 32]);
        assert_eq!(kp.public_key(), kp_same.public_key());

        let pk = kp.public_key();
        let msg = b"vantage-witness-attestation-payload";
        let sig = kp.sign_hybrid(msg, CTX_WITNESS_V1);

        assert!(verify_hybrid(&pk, msg, CTX_WITNESS_V1, &sig));

        // Flip 1 bit in Ed25519 signature -> FAIL
        let mut bad_ed = sig.clone();
        bad_ed.ed25519_sig_hex = flip_first_hex_nibble(&bad_ed.ed25519_sig_hex);
        assert!(!verify_hybrid(&pk, msg, CTX_WITNESS_V1, &bad_ed));

        // Flip 1 bit in ML-DSA-65 signature -> FAIL
        let mut bad_mldsa = sig.clone();
        bad_mldsa.mldsa65_sig_hex = flip_first_hex_nibble(&bad_mldsa.mldsa65_sig_hex);
        assert!(!verify_hybrid(&pk, msg, CTX_WITNESS_V1, &bad_mldsa));

        // Swap domain-separation context -> FAIL
        assert!(!verify_hybrid(&pk, msg, CTX_EVIDENCE_V1, &sig));

        // Malformed hex/length must fail closed without panicking
        let bad_hex = HybridSignature {
            ed25519_sig_hex: "zzzz".to_string(),
            mldsa65_sig_hex: "1234".to_string(),
        };
        assert!(!verify_hybrid(&pk, msg, CTX_WITNESS_V1, &bad_hex));
    }
}
