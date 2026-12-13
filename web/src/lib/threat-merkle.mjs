/**
 * Pure-ESM mirror of contracts/src/VantageThreatRegistry.sol (v3 per-epoch Merkle registry)
 * and api/threat_merkle.py. Zero external dependencies.
 */

const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const ROTC = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const MASK64 = 0xffffffffffffffffn;

/**
 * @param {bigint} x
 * @param {number} n
 */
function rotl64(x, n) {
  const s = BigInt(n);
  return ((x << s) | (x >> (64n - s))) & MASK64;
}

/**
 * @param {BigUint64Array} state
 */
function keccakF1600(state) {
  const bc = new BigUint64Array(5);
  for (let round = 0; round < 24; round += 1) {
    for (let x = 0; x < 5; x += 1) {
      bc[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x += 1) {
      const t = bc[(x + 4) % 5] ^ rotl64(bc[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) {
        state[y + x] ^= t;
      }
    }
    let t = state[1];
    for (let i = 0; i < 24; i += 1) {
      const j = PILN[i];
      const tmp = state[j];
      state[j] = rotl64(t, ROTC[i]);
      t = tmp;
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x += 1) bc[x] = state[y + x];
      for (let x = 0; x < 5; x += 1) {
        state[y + x] ^= (~bc[(x + 1) % 5]) & bc[(x + 2) % 5];
      }
    }
    state[0] ^= RC[round];
  }
}

/**
 * Ethereum Keccak-256 (padding 0x01, 136-byte rate).
 * @param {Uint8Array | string} input
 * @returns {Uint8Array}
 */
export function keccak256Bytes(input) {
  const bytes =
    typeof input === "string"
      ? new TextEncoder().encode(input)
      : input instanceof Uint8Array
        ? input
        : new Uint8Array(input);
  const rate = 136;
  const paddedLen = Math.ceil((bytes.length + 1) / rate) * rate;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] ^= 0x01;
  padded[paddedLen - 1] ^= 0x80;

  const state = new BigUint64Array(25);
  for (let offset = 0; offset < paddedLen; offset += rate) {
    for (let i = 0; i < 17; i += 1) {
      const base = offset + i * 8;
      let lane = 0n;
      for (let b = 0; b < 8; b += 1) {
        lane |= BigInt(padded[base + b]) << BigInt(b * 8);
      }
      state[i] ^= lane;
    }
    keccakF1600(state);
  }

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i += 1) {
    let lane = state[i];
    for (let b = 0; b < 8; b += 1) {
      out[i * 8 + b] = Number((lane >> BigInt(b * 8)) & 0xffn);
    }
  }
  return out;
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  let out = "0x";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function hexToBytes32(hex) {
  const clean = String(hex || "").trim().replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`Expected 32-byte hex string, got ${hex}`);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * @param {Uint8Array | string} input
 * @returns {string}
 */
export function keccak256Hex(input) {
  return bytesToHex(keccak256Bytes(input));
}

export const THREAT_LEAF_TAG = keccak256Hex("VANTAGE_THREAT_LEAF_V1");

/**
 * Left-aligned ASCII bytes32 region code, e.g. "APAC-ID".
 * @param {string} region
 * @returns {Uint8Array}
 */
export function encodeRegionCodeBytes32(region) {
  const clean = String(region || "").trim();
  const ascii = new TextEncoder().encode(clean);
  if (ascii.length === 0 || ascii.length > 32) {
    throw new Error("region must be 1..32 ASCII bytes");
  }
  const out = new Uint8Array(32);
  out.set(ascii);
  return out;
}

/**
 * @param {number | bigint} value
 * @returns {Uint8Array}
 */
function encodeUintWord(value) {
  const v = BigInt(value);
  const out = new Uint8Array(32);
  let cur = v;
  for (let i = 31; i >= 0; i -= 1) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

/**
 * Mirror of VantageThreatRegistry.computeThreatLeaf (OZ StandardMerkleTree double-hash layout).
 * @param {{ domainHash: string; presentationCommitment: string; region: string; verdict: number; epoch: number }} params
 * @returns {string}
 */
export function computeThreatLeaf({ domainHash, presentationCommitment, region, verdict, epoch }) {
  const preimage = new Uint8Array(192);
  preimage.set(hexToBytes32(THREAT_LEAF_TAG), 0);
  preimage.set(hexToBytes32(domainHash), 32);
  preimage.set(hexToBytes32(presentationCommitment), 64);
  preimage.set(encodeRegionCodeBytes32(region), 96);
  preimage.set(encodeUintWord(verdict), 128);
  preimage.set(encodeUintWord(epoch), 160);
  const inner = keccak256Bytes(preimage);
  return bytesToHex(keccak256Bytes(inner));
}

/**
 * Sorted-pair commutative keccak256 matching OpenZeppelin MerkleProof.
 * @param {string} aHex
 * @param {string} bHex
 * @returns {string}
 */
export function hashPairHex(aHex, bHex) {
  const a = hexToBytes32(aHex);
  const b = hexToBytes32(bHex);
  let aLe = true;
  for (let i = 0; i < 32; i += 1) {
    if (a[i] < b[i]) {
      aLe = true;
      break;
    }
    if (a[i] > b[i]) {
      aLe = false;
      break;
    }
  }
  const merged = new Uint8Array(64);
  if (aLe) {
    merged.set(a, 0);
    merged.set(b, 32);
  } else {
    merged.set(b, 0);
    merged.set(a, 32);
  }
  return bytesToHex(keccak256Bytes(merged));
}

/**
 * Builds an OpenZeppelin StandardMerkleTree array over pre-hashed leaves.
 * @param {string[]} leavesHex
 */
export function buildThreatTree(leavesHex) {
  if (!Array.isArray(leavesHex) || leavesHex.length === 0) {
    throw new Error("At least one leaf is required");
  }
  const ordered = [...leavesHex].map((l) => l.toLowerCase()).sort();
  const size = 2 * ordered.length - 1;
  const nodes = new Array(size).fill("");
  for (let i = 0; i < ordered.length; i += 1) {
    nodes[size - 1 - i] = ordered[i];
  }
  for (let i = size - ordered.length - 1; i >= 0; i -= 1) {
    nodes[i] = hashPairHex(nodes[2 * i + 1], nodes[2 * i + 2]);
  }

  /**
   * @param {string} leafHex
   * @returns {string[]}
   */
  function getProof(leafHex) {
    const idx = ordered.indexOf(leafHex.toLowerCase());
    if (idx === -1) throw new Error("Leaf not found in tree");
    let pos = size - 1 - idx;
    const proof = [];
    while (pos > 0) {
      const sibling = pos % 2 === 0 ? pos - 1 : pos + 1;
      proof.push(nodes[sibling]);
      pos = Math.floor((pos - 1) / 2);
    }
    return proof;
  }

  return {
    root: nodes[0],
    leaves: ordered,
    nodes,
    getProof,
  };
}

/**
 * Local mirror of VantageThreatRegistry.verifyThreat fold.
 * @param {string} rootHex
 * @param {string} leafHex
 * @param {string[]} proofHex
 * @returns {boolean}
 */
export function verifyThreatProof(rootHex, leafHex, proofHex) {
  if (!Array.isArray(proofHex) || proofHex.length > 32) return false;
  let computed = leafHex.toLowerCase();
  for (const sibling of proofHex) {
    computed = hashPairHex(computed, sibling);
  }
  return computed === rootHex.toLowerCase();
}

/**
 * Builds ABI calldata for VantageThreatRegistry.verifyThreat(uint64,bytes32,bytes32,bytes32,uint8,bytes32[]).
 * Selector: 0x98c6f7d9
 * @param {{ epoch: number; domainHash: string; presentationCommitment: string; region: string; verdict: number; proof: string[] }} params
 * @returns {string}
 */
export function encodeVerifyThreatCall({
  epoch,
  domainHash,
  presentationCommitment,
  region,
  verdict,
  proof,
}) {
  const words = [
    bytesToHex(encodeUintWord(epoch)).slice(2),
    hexToBytes32(domainHash),
    hexToBytes32(presentationCommitment),
    encodeRegionCodeBytes32(region),
    encodeUintWord(verdict),
    encodeUintWord(6 * 32), // offset to bytes32[] proof
    encodeUintWord(proof.length),
    ...proof.map((p) => hexToBytes32(p)),
  ];
  const hexWords = words.map((w) =>
    typeof w === "string" ? w : bytesToHex(w).slice(2),
  );
  return `0x98c6f7d9${hexWords.join("")}`;
}
