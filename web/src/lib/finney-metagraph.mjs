import crypto from "node:crypto";

export const DEFAULT_FINNEY_RPC = "https://test.finney.opentensor.ai";
export const NETUID_682_CALLDATA = "0xaa02";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const SS58_PREFIX = Buffer.from("SS58PRE", "utf8");

/**
 * Encodes a 32-byte Substrate public key into a Bittensor SS58 address (network prefix 42).
 * @param {Uint8Array} pubkey
 * @returns {string}
 */
export function encodeSs58Address(pubkey, prefix = 42) {
  if (!(pubkey instanceof Uint8Array) || pubkey.length !== 32) {
    throw new Error("SS58 public key must be 32 bytes");
  }
  const payload = new Uint8Array(33);
  payload[0] = prefix & 0xff;
  payload.set(pubkey, 1);

  const hash = crypto.createHash("blake2b512").update(SS58_PREFIX).update(payload).digest();
  const full = new Uint8Array(35);
  full.set(payload, 0);
  full[33] = hash[0];
  full[34] = hash[1];

  let value = 0n;
  for (const byte of full) {
    value = (value << 8n) | BigInt(byte);
  }
  let encoded = "";
  while (value > 0n) {
    const rem = Number(value % 58n);
    encoded = BASE58_ALPHABET[rem] + encoded;
    value /= 58n;
  }
  for (const byte of full) {
    if (byte !== 0) break;
    encoded = `1${encoded}`;
  }
  return encoded;
}

/**
 * @param {Uint8Array} buf
 * @param {number} off
 * @returns {{ value: number; next: number }}
 */
function readCompact(buf, off) {
  if (off >= buf.length) throw new Error("Unexpected EOF reading SCALE compact");
  const mode = buf[off] & 0x03;
  if (mode === 0) {
    return { value: buf[off] >> 2, next: off + 1 };
  }
  if (mode === 1) {
    if (off + 2 > buf.length) throw new Error("Unexpected EOF reading SCALE compact u16");
    const raw = buf[off] | (buf[off + 1] << 8);
    return { value: raw >> 2, next: off + 2 };
  }
  if (mode === 2) {
    if (off + 4 > buf.length) throw new Error("Unexpected EOF reading SCALE compact u32");
    const raw =
      (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
    return { value: raw >>> 2, next: off + 4 };
  }
  const len = (buf[off] >> 2) + 4;
  if (off + 1 + len > buf.length) throw new Error("Unexpected EOF reading SCALE compact big");
  let val = 0n;
  for (let i = len - 1; i >= 0; i -= 1) {
    val = (val << 8n) | BigInt(buf[off + 1 + i]);
  }
  return { value: Number(val), next: off + 1 + len };
}

/**
 * @param {Uint8Array} buf
 * @param {number} off
 * @returns {{ value: bigint; next: number }}
 */
function readCompactBigInt(buf, off) {
  if (off >= buf.length) throw new Error("Unexpected EOF reading SCALE compact");
  const mode = buf[off] & 0x03;
  if (mode !== 3) {
    const res = readCompact(buf, off);
    return { value: BigInt(res.value), next: res.next };
  }
  const len = (buf[off] >> 2) + 4;
  if (off + 1 + len > buf.length) throw new Error("Unexpected EOF reading SCALE compact big");
  let val = 0n;
  for (let i = len - 1; i >= 0; i -= 1) {
    val = (val << 8n) | BigInt(buf[off + 1 + i]);
  }
  return { value: val, next: off + 1 + len };
}

/**
 * @param {Uint8Array} buf
 * @param {number} off
 * @returns {{ values: number[]; next: number }}
 */
function readCompactVec(buf, off) {
  const { value: count, next } = readCompact(buf, off);
  let cursor = next;
  const values = [];
  for (let i = 0; i < count; i += 1) {
    const item = readCompact(buf, cursor);
    values.push(item.value);
    cursor = item.next;
  }
  return { values, next: cursor };
}

/**
 * @param {Uint8Array} buf
 * @param {number} off
 * @returns {{ values: bigint[]; next: number }}
 */
function readCompactBigIntVec(buf, off) {
  const { value: count, next } = readCompact(buf, off);
  let cursor = next;
  const values = [];
  for (let i = 0; i < count; i += 1) {
    const item = readCompactBigInt(buf, cursor);
    values.push(item.value);
    cursor = item.next;
  }
  return { values, next: cursor };
}

/**
 * @param {Uint8Array} buf
 * @param {number} off
 * @returns {{ text: string; next: number }}
 */
function readString(buf, off) {
  const { value: len, next } = readCompact(buf, off);
  if (next + len > buf.length) throw new Error("Unexpected EOF reading SCALE string");
  const text = Buffer.from(buf.subarray(next, next + len)).toString("utf8");
  return { text, next: next + len };
}

/**
 * @param {Uint8Array} buf
 * @param {number} off
 * @returns {number}
 */
function readU32LE(buf, off) {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}

/**
 * @param {Uint8Array} buf
 * @param {number} off
 * @returns {number}
 */
function readU16LE(buf, off) {
  return buf[off] | (buf[off + 1] << 8);
}

/**
 * Decodes `SubnetInfoRuntimeApi_get_metagraph` SCALE hex result into structured NetUID 682 state.
 * Works across arbitrary neuron counts without hardcoded offsets.
 * @param {string} hexResult
 */
export function decodeFinneyMetagraphHex(hexResult) {
  if (typeof hexResult !== "string" || !hexResult.startsWith("0x")) return null;
  const buf = Uint8Array.from(Buffer.from(hexResult.slice(2), "hex"));
  if (buf.length < 64 || buf[0] !== 1) return null;

  let off = 1;
  const netuidRes = readCompact(buf, off);
  const netuid = netuidRes.value;
  off = netuidRes.next;

  const nameVec = readCompactVec(buf, off);
  off = nameVec.next;
  const symbolVec = readCompactVec(buf, off);
  off = symbolVec.next;
  const isDynamic = buf[off] === 1;
  off += 1;

  const subnetNameStr = readString(buf, off);
  off = subnetNameStr.next;
  const githubRepo = readString(buf, off);
  off = githubRepo.next;
  const subnetContact = readString(buf, off);
  off = subnetContact.next;
  const subnetUrl = readString(buf, off);
  off = subnetUrl.next;
  const discord = readString(buf, off);
  off = discord.next;
  const description = readString(buf, off);
  off = description.next;
  const additional = readString(buf, off);
  off = additional.next;
  const logoOrTag = readString(buf, off);
  off = logoOrTag.next;

  const ownerHotkey = encodeSs58Address(buf.subarray(off, off + 32));
  off += 32;
  const ownerColdkey = encodeSs58Address(buf.subarray(off, off + 32));
  off += 32;

  // Scalar fields: 4-byte subnet-level word followed by compact block, tempo, lastStep
  const scalarStart = off + 4;
  const blockRes = readCompact(buf, scalarStart);
  const tempoRes = readCompact(buf, blockRes.next);
  const lastStepRes = readCompact(buf, tempoRes.next);

  // Locate the consecutive Vec<AccountId> (hotkeys) + Vec<AccountId> (coldkeys) boundary
  let vecStart = -1;
  let neuronCount = 0;
  for (let probe = lastStepRes.next; probe < buf.length - 66; probe += 1) {
    try {
      const len1 = readCompact(buf, probe);
      const n = len1.value;
      if (n < 1 || n > 4096) continue;
      const ckOff = len1.next + n * 32;
      if (ckOff + 2 >= buf.length) continue;
      const len2 = readCompact(buf, ckOff);
      if (len2.value !== n) continue;
      const postCkOff = len2.next + n * 32;
      if (postCkOff + 2 >= buf.length) continue;
      const len3 = readCompact(buf, postCkOff);
      if (len3.value === n) {
        vecStart = probe;
        neuronCount = n;
        break;
      }
    } catch {
      // Keep scanning
    }
  }
  if (vecStart === -1) {
    throw new Error("Could not locate neuron AccountId vectors in MetagraphInfo SCALE payload");
  }

  let cursor = vecStart;
  const hkCount = readCompact(buf, cursor);
  cursor = hkCount.next;
  const hotkeys = [];
  for (let i = 0; i < neuronCount; i += 1) {
    hotkeys.push(encodeSs58Address(buf.subarray(cursor, cursor + 32)));
    cursor += 32;
  }

  const ckCount = readCompact(buf, cursor);
  cursor = ckCount.next;
  const coldkeys = [];
  for (let i = 0; i < neuronCount; i += 1) {
    coldkeys.push(encodeSs58Address(buf.subarray(cursor, cursor + 32)));
    cursor += 32;
  }

  // Per-UID byte array (alpha/root flags)
  const preAxon = readCompact(buf, cursor);
  cursor = preAxon.next + preAxon.value;

  // Axons: Vec<AxonInfo> (34 bytes each: u64 block, u32 version, u128 ip, u16 port, u8 ip_type, u8 protocol, u8 p1, u8 p2)
  const axCount = readCompact(buf, cursor);
  cursor = axCount.next;
  const axons = [];
  for (let i = 0; i < axCount.value; i += 1) {
    const ipLow = readU32LE(buf, cursor + 12);
    const port = readU16LE(buf, cursor + 28);
    const ipType = buf[cursor + 30];
    let axon = null;
    if (ipType === 4 && ipLow > 0 && port > 0) {
      const ip = `${(ipLow >>> 24) & 0xff}.${(ipLow >>> 16) & 0xff}.${(ipLow >>> 8) & 0xff}.${ipLow & 0xff}`;
      axon = `${ip}:${port}`;
    }
    axons.push(axon);
    cursor += 34;
  }

  const vpCount = readCompact(buf, cursor);
  cursor = vpCount.next;
  const validatorPermits = Array.from(buf.subarray(cursor, cursor + vpCount.value), (b) => b === 1);
  cursor += vpCount.value;

  const activeCount = readCompact(buf, cursor);
  cursor = activeCount.next;
  const activeFlags = Array.from(buf.subarray(cursor, cursor + activeCount.value), (b) => b === 1);
  cursor += activeCount.value;

  // Skip empty/optional vec (e.g. validator_trust or similar)
  const optVec = readCompact(buf, cursor);
  cursor = optVec.next;
  if (optVec.value > 0) {
    for (let i = 0; i < optVec.value; i += 1) {
      cursor = readCompact(buf, cursor).next;
    }
  }

  const lastUpdateVec = readCompactVec(buf, cursor);
  cursor = lastUpdateVec.next;
  const emissionVec = readCompactBigIntVec(buf, cursor);
  cursor = emissionVec.next;
  const dividendVec = readCompactVec(buf, cursor);
  cursor = dividendVec.next;
  const incentiveVec = readCompactVec(buf, cursor);
  cursor = incentiveVec.next;
  const consensusVec = readCompactVec(buf, cursor);

  const incentiveSum = incentiveVec.values.reduce((acc, v) => acc + v, 0);
  const neurons = [];
  for (let uid = 0; uid < neuronCount; uid += 1) {
    const hotkey = hotkeys[uid] ?? "";
    const coldkey = coldkeys[uid] ?? "";
    const incentiveU16 = incentiveVec.values[uid] ?? 0;
    const dividendU16 = dividendVec.values[uid] ?? 0;
    const emissionRao = emissionVec.values[uid] ?? 0n;
    const axon = axons[uid] ?? null;
    neurons.push({
      uid,
      hotkey,
      hotkeyPrefix: hotkey.slice(0, 8),
      coldkey,
      coldkeyPrefix: coldkey.slice(0, 8),
      axon,
      active: activeFlags[uid] ?? false,
      validatorPermit: validatorPermits[uid] ?? false,
      lastUpdate: lastUpdateVec.values[uid] ?? null,
      incentiveU16,
      incentive: Number((incentiveU16 / 65535).toFixed(6)),
      weight: incentiveSum > 0 ? Number((incentiveU16 / incentiveSum).toFixed(6)) : 0,
      dividend: Number((dividendU16 / 65535).toFixed(6)),
      consensus: Number(((consensusVec.values[uid] ?? 0) / 65535).toFixed(6)),
      emissionAlpha: Number((Number(emissionRao) / 1e9).toFixed(4)),
    });
  }

  return {
    netuid,
    subnetName: subnetNameStr.text || String.fromCharCode(...nameVec.values) || "Vantage",
    isDynamic,
    ownerHotkey,
    ownerColdkey,
    blockNumber: blockRes.value,
    tempo: tempoRes.value,
    lastStep: lastStepRes.value,
    neuronCount,
    distinctHotkeys: new Set(hotkeys).size,
    distinctColdkeys: new Set(coldkeys).size,
    incentivesU16: incentiveVec.values,
    neurons,
  };
}

/**
 * Queries Finney Subtensor RPC `state_call(SubnetInfoRuntimeApi_get_metagraph)` for NetUID 682.
 * @param {{ rpcUrl?: string; fetchImpl?: typeof fetch; timeoutMs?: number }} [options]
 */
export async function fetchFinneyMetagraph(options = {}) {
  const rpcUrl = options.rpcUrl || DEFAULT_FINNEY_RPC;
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? 4500;
  try {
    const res = await fetchImpl(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "state_call",
        params: ["SubnetInfoRuntimeApi_get_metagraph", NETUID_682_CALLDATA],
      }),
      cache: "no-store",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return null;
    const json = await res.json();
    if (!json || typeof json.result !== "string") return null;
    return decodeFinneyMetagraphHex(json.result);
  } catch {
    return null;
  }
}
