//! Per-epoch threat Merkle tree that matches `VantageThreatRegistry.verifyThreat` and the
//! Python module `api/threat_merkle.py` byte for byte.
//!
//! Leaf: `keccak256(bytes.concat(keccak256(abi.encode(THREAT_LEAF_TAG, domainHash,
//! presentationCommitment, regionCode, verdict, epoch))))` (OpenZeppelin double hash).
//! Tree: OpenZeppelin `StandardMerkleTree` layout with sorted-pair (commutative) node hashing.

use crate::error::{Result, VantageError};
use crate::registry::{function_selector, keccak256};

/// Same bound as the contract's `MAX_MERKLE_PROOF_DEPTH`.
pub const MAX_MERKLE_PROOF_DEPTH: usize = 32;

pub const VERDICT_BENIGN: u8 = 1;
pub const VERDICT_SUSPICIOUS: u8 = 2;
pub const VERDICT_MALICIOUS: u8 = 3;

const VERIFY_THREAT_SIGNATURE: &str =
    "verifyThreat(uint64,bytes32,bytes32,bytes32,uint8,bytes32[])";

/// `keccak256("VANTAGE_THREAT_LEAF_V1")`, the domain tag of every leaf.
pub fn threat_leaf_tag() -> [u8; 32] {
    keccak256(b"VANTAGE_THREAT_LEAF_V1")
}

/// Left-aligned ASCII `bytes32` region code, for example `bytes32("APAC-ID")`.
pub fn region_code(region: &str) -> Result<[u8; 32]> {
    let text = region.trim();
    if text.is_empty() || text.len() > 32 || !text.is_ascii() {
        return Err(VantageError::Validation(
            "region code must be 1..=32 ASCII bytes".to_string(),
        ));
    }
    let mut out = [0u8; 32];
    out[..text.len()].copy_from_slice(text.as_bytes());
    Ok(out)
}

fn uint_word(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
}

/// Mirror of `VantageThreatRegistry.computeThreatLeaf`.
pub fn compute_threat_leaf(
    domain_hash: &[u8; 32],
    presentation_commitment: &[u8; 32],
    region_code: &[u8; 32],
    verdict: u8,
    epoch: u64,
) -> [u8; 32] {
    let mut enc = Vec::with_capacity(6 * 32);
    enc.extend_from_slice(&threat_leaf_tag());
    enc.extend_from_slice(domain_hash);
    enc.extend_from_slice(presentation_commitment);
    enc.extend_from_slice(region_code);
    enc.extend_from_slice(&uint_word(u64::from(verdict)));
    enc.extend_from_slice(&uint_word(epoch));
    keccak256(&keccak256(&enc))
}

/// Sorted-pair keccak256, identical to OpenZeppelin `Hashes.commutativeKeccak256`.
pub fn hash_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    if a <= b {
        buf[..32].copy_from_slice(a);
        buf[32..].copy_from_slice(b);
    } else {
        buf[..32].copy_from_slice(b);
        buf[32..].copy_from_slice(a);
    }
    keccak256(&buf)
}

/// A built tree: the root, the sorted leaves and the flat OpenZeppelin node array.
#[derive(Debug, Clone)]
pub struct ThreatTree {
    pub root: [u8; 32],
    pub leaves: Vec<[u8; 32]>,
    nodes: Vec<[u8; 32]>,
}

impl ThreatTree {
    /// Build the OpenZeppelin `StandardMerkleTree` layout over already-hashed leaves.
    /// Rejects an empty batch and duplicate leaves.
    pub fn build(leaves: &[[u8; 32]]) -> Result<Self> {
        if leaves.is_empty() {
            return Err(VantageError::Validation(
                "a threat tree needs at least one leaf".to_string(),
            ));
        }
        let mut ordered = leaves.to_vec();
        ordered.sort_unstable();
        if ordered.windows(2).any(|w| w[0] == w[1]) {
            return Err(VantageError::Validation(
                "duplicate leaf in batch".to_string(),
            ));
        }
        let size = 2 * ordered.len() - 1;
        let mut nodes = vec![[0u8; 32]; size];
        for (i, leaf) in ordered.iter().enumerate() {
            nodes[size - 1 - i] = *leaf;
        }
        for i in (0..size - ordered.len()).rev() {
            nodes[i] = hash_pair(&nodes[2 * i + 1], &nodes[2 * i + 2]);
        }
        Ok(Self {
            root: nodes[0],
            leaves: ordered,
            nodes,
        })
    }

    /// Sibling path from `leaf` to the root, in the order `verifyThreat` consumes it.
    pub fn proof(&self, leaf: &[u8; 32]) -> Result<Vec<[u8; 32]>> {
        let index = self
            .leaves
            .iter()
            .position(|l| l == leaf)
            .ok_or_else(|| VantageError::Validation("leaf is not in the tree".to_string()))?;
        let mut pos = self.nodes.len() - 1 - index;
        let mut path = Vec::new();
        while pos > 0 {
            let sibling = if pos.is_multiple_of(2) {
                pos - 1
            } else {
                pos + 1
            };
            path.push(self.nodes[sibling]);
            pos = (pos - 1) / 2;
        }
        if path.len() > MAX_MERKLE_PROOF_DEPTH {
            return Err(VantageError::Validation(
                "proof exceeds MAX_MERKLE_PROOF_DEPTH".to_string(),
            ));
        }
        Ok(path)
    }
}

/// Local mirror of the on-chain `verifyThreat` fold (without the epoch or revocation lookup).
pub fn verify_threat_proof(root: &[u8; 32], leaf: &[u8; 32], proof: &[[u8; 32]]) -> bool {
    if proof.len() > MAX_MERKLE_PROOF_DEPTH {
        return false;
    }
    let computed = proof.iter().fold(*leaf, |acc, sib| hash_pair(&acc, sib));
    &computed == root
}

/// Calldata for the free `verifyThreat` view (use with `eth_call`).
pub fn encode_verify_threat_call(
    epoch: u64,
    domain_hash: &[u8; 32],
    presentation_commitment: &[u8; 32],
    region_code: &[u8; 32],
    verdict: u8,
    proof: &[[u8; 32]],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + (8 + proof.len()) * 32);
    out.extend_from_slice(&function_selector(VERIFY_THREAT_SIGNATURE));
    out.extend_from_slice(&uint_word(epoch));
    out.extend_from_slice(domain_hash);
    out.extend_from_slice(presentation_commitment);
    out.extend_from_slice(region_code);
    out.extend_from_slice(&uint_word(u64::from(verdict)));
    out.extend_from_slice(&uint_word(6 * 32));
    out.extend_from_slice(&uint_word(proof.len() as u64));
    for node in proof {
        out.extend_from_slice(node);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{coerce_bytes32, compute_domain_hash};

    fn h(s: &str) -> [u8; 32] {
        coerce_bytes32(s, "test").unwrap()
    }

    /// Vectors produced by `api/threat_merkle.py` (records a/b/c-drain.xyz, epoch 7).
    fn python_records() -> Vec<[u8; 32]> {
        [
            ("a-drain.xyz", "APAC-ID", 3u8),
            ("b-drain.xyz", "LATAM-BR", 3),
            ("c-drain.xyz", "EU-DE", 2),
        ]
        .iter()
        .map(|(d, r, v)| {
            compute_threat_leaf(
                &compute_domain_hash(d).unwrap(),
                &keccak256(d.as_bytes()),
                &region_code(r).unwrap(),
                *v,
                7,
            )
        })
        .collect()
    }

    #[test]
    fn leaf_tag_matches_contract_and_python() {
        assert_eq!(
            threat_leaf_tag(),
            h("0x5c83aa19834ed60c88765cf5b788a01b9a8b86257eb4508a5475d436fbb35b75")
        );
    }

    #[test]
    fn root_leaves_and_proofs_match_python() {
        let leaves = python_records();
        assert_eq!(
            leaves[0],
            h("0xd6ade2bf0e0f8283cffc0dbdbf8ff743e4336b61228c49f7e21dbe7c537346fc")
        );
        assert_eq!(
            leaves[1],
            h("0xcb6a106be60cf3527b81942403ec4471e304cdcd1d9ad0c5a08723779183502b")
        );
        let tree = ThreatTree::build(&leaves).unwrap();
        assert_eq!(
            tree.root,
            h("0x0c0df7c2140203c9d8f4b101362cdd6f1b5a22bbc82de4970942eac97ea91450")
        );
        assert_eq!(
            tree.proof(&leaves[0]).unwrap(),
            vec![h(
                "0xc5bd4c78a025724006e25a18e9ec980eb39194a014eadd3f3836da221c63c5e1"
            )]
        );
        let p1 = tree.proof(&leaves[1]).unwrap();
        assert_eq!(
            p1,
            vec![
                h("0xa4a38302a8ec2e9a500b9482bbd786fac9a65b9709f5db92dfd7f6b2ba715b33"),
                h("0xd6ade2bf0e0f8283cffc0dbdbf8ff743e4336b61228c49f7e21dbe7c537346fc"),
            ]
        );
        for leaf in &leaves {
            assert!(verify_threat_proof(
                &tree.root,
                leaf,
                &tree.proof(leaf).unwrap()
            ));
        }
        assert!(!verify_threat_proof(&tree.root, &leaves[0], &p1));
    }

    #[test]
    fn verify_threat_calldata_matches_python() {
        let leaves = python_records();
        let tree = ThreatTree::build(&leaves).unwrap();
        let dh = compute_domain_hash("b-drain.xyz").unwrap();
        let cd = encode_verify_threat_call(
            7,
            &dh,
            &keccak256(b"b-drain.xyz"),
            &region_code("LATAM-BR").unwrap(),
            3,
            &tree.proof(&leaves[1]).unwrap(),
        );
        assert_eq!(
            hex::encode(cd),
            "98c6f7d90000000000000000000000000000000000000000000000000000000000000007efe5369d9ad47efa79d4fcda1c83307be80d600ad73fb0b3c38158cbbc97a232efe5369d9ad47efa79d4fcda1c83307be80d600ad73fb0b3c38158cbbc97a2324c4154414d2d4252000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000000000000000000002a4a38302a8ec2e9a500b9482bbd786fac9a65b9709f5db92dfd7f6b2ba715b33d6ade2bf0e0f8283cffc0dbdbf8ff743e4336b61228c49f7e21dbe7c537346fc"
        );
    }

    #[test]
    fn rejects_empty_duplicate_and_bad_region() {
        assert!(ThreatTree::build(&[]).is_err());
        let l = python_records()[0];
        assert!(ThreatTree::build(&[l, l]).is_err());
        assert!(region_code("").is_err());
        assert!(region_code(&"X".repeat(33)).is_err());
        let single = ThreatTree::build(&[l]).unwrap();
        assert_eq!(single.root, l);
        assert!(single.proof(&l).unwrap().is_empty());
        assert!(single.proof(&[0u8; 32]).is_err());
        assert!(!verify_threat_proof(&l, &l, &[[0u8; 32]; 33]));
    }
}
