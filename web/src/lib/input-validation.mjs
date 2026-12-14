/**
 * Pure input validation and normalization helpers shared between
 * MerkleRegistryExplorer, CloakingInspector, VantageHero, PreClickGuardShowcase,
 * and Node unit tests.
 */

export const MERKLE_INPUT_VALIDATION_MESSAGE =
  "Enter a valid domain (e.g. exodue.com), URL, 0x... hash, or Copy Evidence JSON.";

export const URL_INPUT_VALIDATION_MESSAGE =
  "Enter a valid domain or URL without spaces (e.g. https://app.uniswap.org or exodue.com).";

const HEX32_REGEX = /^(0x)?[0-9a-f]{64}$/i;
const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const DNS_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const TLD_REGEX = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i;

/**
 * Checks whether a hostname is a syntactically valid domain name (or IPv4)
 * without spaces, percent-encoding, or bare prose words.
 *
 * @param {string} hostname
 * @returns {boolean}
 */
export function isValidDomainHostname(hostname) {
  const clean = String(hostname || "").trim().toLowerCase().replace(/\.$/, "");
  if (!clean || clean.length > 253) return false;
  if (/[\s%]/.test(clean)) return false;
  if (IPV4_REGEX.test(clean)) {
    return clean.split(".").every((octet) => {
      const n = Number(octet);
      return Number.isInteger(n) && n >= 0 && n <= 255;
    });
  }
  if (!clean.includes(".")) return false;
  const labels = clean.split(".");
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!DNS_LABEL_REGEX.test(label)) return false;
  }
  const tld = labels[labels.length - 1];
  return TLD_REGEX.test(tld);
}

/**
 * Extracts a normalized hostname from a domain or URL string if and only if
 * the input is a valid URL or hostname (never turning arbitrary prose with
 * spaces into `%20`-encoded pseudo-hostnames).
 *
 * @param {string} raw
 * @returns {string}
 */
export function normalizeDomainInput(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";

  const hasExplicitHttpScheme = /^https?:\/\//i.test(trimmed);
  if (/\s/.test(trimmed)) {
    if (!hasExplicitHttpScheme) return "";
    // Allow explicit http(s):// URLs only if authority/host portion has no spaces
    const afterScheme = trimmed.replace(/^https?:\/\//i, "");
    const authority = afterScheme.split(/[/?#]/)[0] || "";
    if (!authority || /\s/.test(authority)) return "";
  }

  try {
    const withProto = hasExplicitHttpScheme ? trimmed : `https://${trimmed}`;
    const parsed = new URL(withProto);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    const host = parsed.hostname.toLowerCase();
    if (!isValidDomainHostname(host)) return "";
    return host;
  } catch {
    return "";
  }
}

/**
 * Validates and normalizes a URL or domain pasted into Inspector, Hero, or Guard.
 * Rejects prose with spaces instead of encoding them into `%20` hostnames.
 *
 * @param {string} raw
 * @returns {{ ok: boolean; normalizedUrl: string; hostname: string; error: string | null }}
 */
export function validateUrlOrDomainInput(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) {
    return {
      ok: false,
      normalizedUrl: "",
      hostname: "",
      error: URL_INPUT_VALIDATION_MESSAGE,
    };
  }

  const hasExplicitHttpScheme = /^https?:\/\//i.test(trimmed);
  if (/\s/.test(trimmed)) {
    if (!hasExplicitHttpScheme) {
      return {
        ok: false,
        normalizedUrl: "",
        hostname: "",
        error: URL_INPUT_VALIDATION_MESSAGE,
      };
    }
    const afterScheme = trimmed.replace(/^https?:\/\//i, "");
    const authority = afterScheme.split(/[/?#]/)[0] || "";
    if (!authority || /\s/.test(authority)) {
      return {
        ok: false,
        normalizedUrl: "",
        hostname: "",
        error: URL_INPUT_VALIDATION_MESSAGE,
      };
    }
  }

  try {
    const withProto = hasExplicitHttpScheme ? trimmed : `https://${trimmed}`;
    const parsed = new URL(withProto);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return {
        ok: false,
        normalizedUrl: "",
        hostname: "",
        error: URL_INPUT_VALIDATION_MESSAGE,
      };
    }
    const hostname = parsed.hostname.toLowerCase();
    if (!isValidDomainHostname(hostname)) {
      return {
        ok: false,
        normalizedUrl: "",
        hostname: "",
        error: URL_INPUT_VALIDATION_MESSAGE,
      };
    }
    return {
      ok: true,
      normalizedUrl: parsed.href,
      hostname,
      error: null,
    };
  } catch {
    return {
      ok: false,
      normalizedUrl: "",
      hostname: "",
      error: URL_INPUT_VALIDATION_MESSAGE,
    };
  }
}

/**
 * @param {unknown} value
 * @returns {string | null}
 */
function parseHex32(value) {
  if (typeof value !== "string") return null;
  const clean = value.trim().toLowerCase();
  if (!HEX32_REGEX.test(clean)) return null;
  return clean.startsWith("0x") ? clean : `0x${clean}`;
}

/**
 * Parses a Merkle Registry lookup input supporting:
 * - Multi-line `Copy Evidence` JSON bundles
 * - 32-byte hex `domain_hash` / `evidence_hash` (`0x...` or 64 hex chars)
 * - Full `http(s)://...` URLs (including encoded queries)
 * - Plain hostnames (e.g. `exodue.com`, `arb-airdrop-claim.example`)
 *
 * Rejects arbitrary prose / spaces cleanly with an inline validation message
 * instead of turning spaces into `%20` garbage.
 *
 * @param {string} raw
 * @returns {{
 *   ok: boolean;
 *   domain: string;
 *   domainHash: string | null;
 *   evidenceHash: string | null;
 *   displayInput: string;
 *   error: string | null;
 * }}
 */
export function parseMerkleLookupInput(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) {
    return {
      ok: false,
      domain: "",
      domainHash: null,
      evidenceHash: null,
      displayInput: "",
      error: MERKLE_INPUT_VALIDATION_MESSAGE,
    };
  }

  // 1. Copy Evidence JSON (may be multi-line with whitespace)
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return {
          ok: false,
          domain: "",
          domainHash: null,
          evidenceHash: null,
          displayInput: "",
          error: MERKLE_INPUT_VALIDATION_MESSAGE,
        };
      }
      const obj = /** @type {Record<string, unknown>} */ (parsed);
      const rc =
        obj.registry_commitment && typeof obj.registry_commitment === "object"
          ? /** @type {Record<string, unknown>} */ (obj.registry_commitment)
          : {};
      const targetUrl =
        typeof obj.target_url === "string"
          ? obj.target_url
          : typeof obj.sanitized_url === "string"
            ? obj.sanitized_url
            : typeof obj.domain === "string"
              ? obj.domain
              : typeof obj.url === "string"
                ? obj.url
                : "";
      const domain = targetUrl ? normalizeDomainInput(targetUrl) : "";
      const domainHash =
        parseHex32(rc.domain_hash) ||
        parseHex32(rc.domainHash) ||
        parseHex32(obj.domain_hash) ||
        parseHex32(obj.domainHash);
      const rawEh =
        parseHex32(obj.evidence_hash) ||
        parseHex32(obj.evidenceHash) ||
        parseHex32(rc.evidence_bytes32) ||
        parseHex32(rc.evidence_hash);
      const evidenceHash = rawEh ? rawEh.replace(/^0x/, "") : null;

      if (!domain && !domainHash && !evidenceHash) {
        return {
          ok: false,
          domain: "",
          domainHash: null,
          evidenceHash: null,
          displayInput: "",
          error: MERKLE_INPUT_VALIDATION_MESSAGE,
        };
      }

      return {
        ok: true,
        domain,
        domainHash,
        evidenceHash,
        displayInput: domain || domainHash || rawEh || "",
        error: null,
      };
    } catch {
      return {
        ok: false,
        domain: "",
        domainHash: null,
        evidenceHash: null,
        displayInput: "",
        error: MERKLE_INPUT_VALIDATION_MESSAGE,
      };
    }
  }

  // 2. 32-byte hex hash (domain_hash or evidence_hash)
  const hex32 = parseHex32(trimmed);
  if (hex32) {
    return {
      ok: true,
      domain: "",
      domainHash: hex32,
      evidenceHash: hex32.replace(/^0x/, ""),
      displayInput: hex32,
      error: null,
    };
  }

  // 3. Domain or URL (strictly rejects prose with spaces)
  const domain = normalizeDomainInput(trimmed);
  if (!domain) {
    return {
      ok: false,
      domain: "",
      domainHash: null,
      evidenceHash: null,
      displayInput: "",
      error: MERKLE_INPUT_VALIDATION_MESSAGE,
    };
  }

  return {
    ok: true,
    domain,
    domainHash: null,
    evidenceHash: null,
    displayInput: domain,
    error: null,
  };
}
