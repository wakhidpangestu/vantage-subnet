//! Validator-side IP/CIDR and ASN tier verifier for Vantage Geo-Miners.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use ipnet::IpNet;
use regex::Regex;
use serde_json::Value;

pub const VALID_ASN_TIERS: [&str; 3] = ["residential", "mobile", "datacenter"];

/// Deterministic cloud/datacenter ASNs across major hosting and CDN providers.
pub fn datacenter_provider_for_asn(norm_asn: &str) -> Option<&'static str> {
    match norm_asn {
        "AS16509" | "AS14618" => Some("aws"),
        "AS15169" | "AS396982" => Some("gcp"),
        "AS8075" => Some("azure"),
        "AS13335" => Some("cloudflare"),
        "AS14061" => Some("digitalocean"),
        "AS24940" => Some("hetzner"),
        "AS16276" => Some("ovh"),
        "AS20473" => Some("vultr"),
        "AS63949" => Some("linode"),
        "AS31898" => Some("oracle"),
        "AS51167" => Some("contabo"),
        "AS60781" | "AS28753" => Some("leaseweb"),
        "AS9009" => Some("m247"),
        "AS12876" => Some("scaleway"),
        "AS45102" | "AS37963" => Some("alibaba"),
        "AS36352" => Some("colocrossing"),
        "AS36007" => Some("kamatera"),
        "AS47583" => Some("hostinger"),
        "AS174" => Some("cogent"),
        "AS24961" => Some("myloc"),
        "AS197540" => Some("netcup"),
        "AS212238" => Some("datacamp"),
        _ => None,
    }
}

const RAW_DATACENTER_CIDRS: &[(&str, &str)] = &[
    // AWS (AS16509 / AS14618)
    ("3.80.0.0/12", "aws"),
    ("3.208.0.0/12", "aws"),
    ("13.52.0.0/14", "aws"),
    ("13.212.0.0/14", "aws"),
    ("18.136.0.0/14", "aws"),
    ("18.204.0.0/14", "aws"),
    ("18.228.0.0/14", "aws"),
    ("35.160.0.0/13", "aws"),
    ("52.0.0.0/11", "aws"),
    ("54.144.0.0/12", "aws"),
    ("54.160.0.0/11", "aws"),
    ("54.224.0.0/12", "aws"),
    ("108.136.0.0/15", "aws"),
    ("2600:1f18::/33", "aws"),
    // GCP (AS15169 / AS396982)
    ("8.8.4.0/24", "gcp"),
    ("8.8.8.0/24", "gcp"),
    ("34.64.0.0/10", "gcp"),
    ("35.184.0.0/13", "gcp"),
    ("35.192.0.0/12", "gcp"),
    ("35.208.0.0/12", "gcp"),
    ("35.224.0.0/12", "gcp"),
    ("35.240.0.0/13", "gcp"),
    ("2600:1900::/28", "gcp"),
    // Azure (AS8075)
    ("20.36.0.0/14", "azure"),
    ("20.40.0.0/13", "azure"),
    ("20.48.0.0/12", "azure"),
    ("20.64.0.0/10", "azure"),
    ("40.64.0.0/10", "azure"),
    ("52.160.0.0/11", "azure"),
    ("2603:1000::/24", "azure"),
    // Cloudflare (AS13335)
    ("1.0.0.0/24", "cloudflare"),
    ("1.1.1.0/24", "cloudflare"),
    ("104.16.0.0/12", "cloudflare"),
    ("162.158.0.0/15", "cloudflare"),
    ("172.64.0.0/13", "cloudflare"),
    ("2606:4700::/32", "cloudflare"),
    // DigitalOcean (AS14061)
    ("134.209.0.0/16", "digitalocean"),
    ("138.68.0.0/16", "digitalocean"),
    ("142.93.0.0/16", "digitalocean"),
    ("159.65.0.0/16", "digitalocean"),
    ("159.89.0.0/16", "digitalocean"),
    ("165.22.0.0/16", "digitalocean"),
    ("167.71.0.0/16", "digitalocean"),
    ("167.99.0.0/16", "digitalocean"),
    ("2400:6180::/32", "digitalocean"),
    ("2604:a880::/32", "digitalocean"),
    // Hetzner (AS24940)
    ("5.9.0.0/16", "hetzner"),
    ("65.21.0.0/16", "hetzner"),
    ("88.99.0.0/16", "hetzner"),
    ("95.216.0.0/16", "hetzner"),
    ("116.202.0.0/16", "hetzner"),
    ("135.181.0.0/16", "hetzner"),
    ("138.201.0.0/16", "hetzner"),
    ("168.119.0.0/16", "hetzner"),
    ("2a01:4f8::/32", "hetzner"),
    // OVH (AS16276)
    ("51.38.0.0/16", "ovh"),
    ("51.68.0.0/16", "ovh"),
    ("51.75.0.0/16", "ovh"),
    ("51.77.0.0/16", "ovh"),
    ("51.79.0.0/16", "ovh"),
    ("51.83.0.0/16", "ovh"),
    ("51.89.0.0/16", "ovh"),
    ("54.36.0.0/16", "ovh"),
    ("145.239.0.0/16", "ovh"),
    ("2001:41d0::/32", "ovh"),
    // Vultr (AS20473)
    ("45.32.0.0/16", "vultr"),
    ("45.63.0.0/16", "vultr"),
    ("45.76.0.0/16", "vultr"),
    ("45.77.0.0/16", "vultr"),
    ("66.42.0.0/16", "vultr"),
    ("108.61.0.0/16", "vultr"),
    ("149.28.0.0/16", "vultr"),
    ("207.148.0.0/16", "vultr"),
    ("2001:19f0::/32", "vultr"),
    // Linode / Akamai Cloud (AS63949)
    ("45.33.0.0/17", "linode"),
    ("45.56.64.0/18", "linode"),
    ("45.79.0.0/16", "linode"),
    ("50.116.0.0/18", "linode"),
    ("139.162.0.0/16", "linode"),
    ("172.104.0.0/15", "linode"),
    ("172.232.0.0/13", "linode"),
    ("2600:3c00::/32", "linode"),
    // Oracle Cloud (AS31898)
    ("129.146.0.0/16", "oracle"),
    ("129.153.0.0/16", "oracle"),
    ("130.61.0.0/16", "oracle"),
    ("132.145.0.0/16", "oracle"),
    ("140.238.0.0/16", "oracle"),
    ("150.136.0.0/16", "oracle"),
    ("152.67.0.0/16", "oracle"),
    ("2603:c020::/32", "oracle"),
    // Contabo (AS51167)
    ("5.189.128.0/18", "contabo"),
    ("161.97.64.0/18", "contabo"),
    ("173.212.192.0/18", "contabo"),
    ("207.180.192.0/18", "contabo"),
    ("2a02:c207::/32", "contabo"),
    // LeaseWeb (AS60781 / AS28753)
    ("5.79.64.0/18", "leaseweb"),
    ("37.48.64.0/18", "leaseweb"),
    ("85.17.0.0/16", "leaseweb"),
    ("209.58.128.0/18", "leaseweb"),
    // M247 (AS9009)
    ("37.120.128.0/17", "m247"),
    ("89.45.64.0/18", "m247"),
    ("146.70.0.0/16", "m247"),
    ("185.216.32.0/22", "m247"),
    // Scaleway (AS12876)
    ("51.15.0.0/16", "scaleway"),
    ("51.158.0.0/15", "scaleway"),
    ("62.210.0.0/16", "scaleway"),
    ("163.172.0.0/16", "scaleway"),
    ("2001:bc8::/32", "scaleway"),
    // Alibaba / Aliyun (AS45102 / AS37963)
    ("8.208.0.0/13", "alibaba"),
    ("39.96.0.0/13", "alibaba"),
    ("47.88.0.0/14", "alibaba"),
    ("47.240.0.0/13", "alibaba"),
    // ColoCrossing / RackNerd (AS36352)
    ("23.94.0.0/16", "colocrossing"),
    ("107.172.0.0/14", "colocrossing"),
    ("192.227.128.0/17", "colocrossing"),
    ("198.23.128.0/17", "colocrossing"),
    // Hostinger (AS47583)
    ("31.170.160.0/21", "hostinger"),
    ("82.180.152.0/21", "hostinger"),
    ("147.93.0.0/16", "hostinger"),
    ("185.224.136.0/22", "hostinger"),
    // netcup (AS197540)
    ("46.38.224.0/19", "netcup"),
    ("152.53.0.0/16", "netcup"),
    ("185.183.156.0/22", "netcup"),
    ("193.29.60.0/22", "netcup"),
    // Datacamp / CDN77 (AS212238)
    ("138.199.0.0/18", "datacamp"),
    ("143.244.32.0/19", "datacamp"),
    ("185.229.59.0/24", "datacamp"),
    ("195.181.160.0/19", "datacamp"),
    // Kamatera (AS36007)
    ("185.174.136.0/22", "kamatera"),
    ("194.156.100.0/22", "kamatera"),
];

fn datacenter_cidrs() -> &'static Vec<(IpNet, &'static str)> {
    static CIDRS: OnceLock<Vec<(IpNet, &'static str)>> = OnceLock::new();
    CIDRS.get_or_init(|| {
        RAW_DATACENTER_CIDRS
            .iter()
            .map(|(cidr, prov)| (cidr.parse::<IpNet>().expect("valid built-in CIDR"), *prov))
            .collect()
    })
}

fn asn_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(?:AS)?(\d+)\b").expect("valid ASN regex"))
}

/// Normalize an ASN string such as '16509' or 'as16509 Amazon' to 'AS16509'.
pub fn normalize_asn(raw_asn: Option<&str>) -> Option<String> {
    let cleaned = raw_asn?.trim();
    if cleaned.is_empty() {
        return None;
    }
    let caps = asn_regex().captures(cleaned)?;
    let num: u64 = caps.get(1)?.as_str().parse().ok()?;
    Some(format!("AS{num}"))
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_documentation()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (CGNAT)
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // 240.0.0.0/4 (reserved)
    if o[0] >= 240 {
        return false;
    }
    true
}

pub fn is_global_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
        return false;
    }
    let segs = ip.segments();
    // Deprecated IPv4-compatible ::/96 (includes ::/128 and ::1/128)
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        return false;
    }
    // IPv4-mapped ::ffff:0:0/96
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0xffff
    {
        return false;
    }
    // IPv4-translated ::ffff:0:0:0/96
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        return false;
    }
    // NAT64 well-known 64:ff9b::/96
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        return false;
    }
    // NAT64 local-use 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return false;
    }
    // Discard-only 100::/64
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return false;
    }
    // Teredo 2001::/32
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return false;
    }
    // Benchmarking 2001:2::/48
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000 {
        return false;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    // 6to4 2002::/16
    if segs[0] == 0x2002 {
        return false;
    }
    // Documentation 3fff::/20
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000 {
        return false;
    }
    // Unique local (fc00::/7)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local unicast (fe80::/10)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Deprecated site-local (fec0::/10)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    true
}

/// Return a parsed IP address only when it is globally routable (non-loopback, non-private).
pub fn parse_public_ip(raw_ip: Option<&str>) -> Option<IpAddr> {
    let cleaned = raw_ip?.trim();
    if cleaned.is_empty() || cleaned.contains('%') {
        return None;
    }
    let parsed: IpAddr = cleaned.parse().ok()?;
    let addr = match parsed {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 @ IpAddr::V4(_) => v4,
    };
    let global = match addr {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    };
    if global {
        Some(addr)
    } else {
        None
    }
}

/// Return true when `raw_ip` parses as a globally routable public IP address.
pub fn is_globally_routable_ip(raw_ip: &str) -> bool {
    parse_public_ip(Some(raw_ip)).is_some()
}

#[derive(Debug, Clone, Default)]
struct CachedAsnDb {
    mtime_ns: u128,
    asn_overrides: HashMap<String, String>,
    cidr_overrides: Vec<(IpNet, String)>,
}

fn db_cache() -> &'static Mutex<HashMap<String, Arc<CachedAsnDb>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<CachedAsnDb>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ingest_override_entries(
    map: &serde_json::Map<String, Value>,
    asn_overrides: &mut HashMap<String, String>,
    cidr_overrides: &mut Vec<(IpNet, String)>,
) {
    for (raw_key, raw_tier_val) in map {
        let Some(raw_tier) = raw_tier_val.as_str() else {
            continue;
        };
        let tier = raw_tier.trim().to_lowercase();
        if !VALID_ASN_TIERS.contains(&tier.as_str()) {
            continue;
        }
        let key = raw_key.trim();
        if key.is_empty() {
            continue;
        }
        if key.contains('/') || key.contains('.') || key.contains(':') {
            if let Ok(net) = parse_ip_or_cidr(key) {
                cidr_overrides.push((net, tier));
                continue;
            }
        }
        if let Some(norm_asn) = normalize_asn(Some(key)) {
            asn_overrides.insert(norm_asn, tier);
        }
    }
}

fn parse_ip_or_cidr(key: &str) -> std::result::Result<IpNet, ()> {
    if let Ok(net) = key.parse::<IpNet>() {
        return Ok(net.trunc());
    }
    if let Ok(ip) = key.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    Err(())
}

fn load_asn_override_db(asn_db_path: Option<&str>) -> Option<Arc<CachedAsnDb>> {
    let env_path = std::env::var("VANTAGE_ASN_DB_PATH").ok();
    let raw_path = match asn_db_path {
        Some(p) => p,
        None => env_path.as_deref()?,
    };
    let path_str = raw_path.trim();
    if path_str.is_empty() {
        return None;
    }
    let path = Path::new(path_str);
    if !path.is_file() {
        return None;
    }
    let resolved = path
        .canonicalize()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path_str.to_string());
    let meta = fs::metadata(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    {
        let cache = db_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cached) = cache.get(&resolved) {
            if cached.mtime_ns == mtime_ns {
                return Some(Arc::clone(cached));
            }
        }
    }

    let text = fs::read_to_string(path).ok()?;
    let Value::Object(payload) = serde_json::from_str::<Value>(&text).ok()? else {
        return None;
    };

    let mut asn_overrides = HashMap::new();
    let mut cidr_overrides = Vec::new();
    ingest_override_entries(&payload, &mut asn_overrides, &mut cidr_overrides);
    for section in ["asns", "cidrs", "ips", "overrides"] {
        if let Some(Value::Object(sub)) = payload.get(section) {
            ingest_override_entries(sub, &mut asn_overrides, &mut cidr_overrides);
        }
    }
    cidr_overrides.sort_by_key(|a| std::cmp::Reverse(a.0.prefix_len()));

    let entry = Arc::new(CachedAsnDb {
        mtime_ns,
        asn_overrides,
        cidr_overrides,
    });
    let mut cache = db_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    cache.insert(resolved, Arc::clone(&entry));
    Some(entry)
}

fn match_cidr_tier(addr: IpAddr, networks: &[(IpNet, String)]) -> Option<&str> {
    for (net, tier) in networks {
        if net.contains(&addr) {
            return Some(tier.as_str());
        }
    }
    None
}

/// Return true when `observed_ip` is a public IP inside a known cloud/datacenter CIDR.
pub fn is_datacenter_ip(observed_ip: Option<&str>) -> bool {
    let Some(pub_ip) = parse_public_ip(observed_ip) else {
        return false;
    };
    datacenter_cidrs()
        .iter()
        .any(|(net, _)| net.contains(&pub_ip))
}

const BUNDLED_DATACENTER_ASNS_JSON: &str =
    include_str!("../../../../subnet/data/datacenter_asns.json");

fn load_bundled_datacenter_db() -> &'static CachedAsnDb {
    static BUNDLED: OnceLock<CachedAsnDb> = OnceLock::new();
    BUNDLED.get_or_init(|| {
        let mut asn_overrides = HashMap::new();
        let mut cidr_overrides = Vec::new();
        if let Ok(Value::Object(payload)) =
            serde_json::from_str::<Value>(BUNDLED_DATACENTER_ASNS_JSON)
        {
            ingest_override_entries(&payload, &mut asn_overrides, &mut cidr_overrides);
            for section in ["asns", "cidrs", "ips", "overrides"] {
                if let Some(Value::Object(sub)) = payload.get(section) {
                    ingest_override_entries(sub, &mut asn_overrides, &mut cidr_overrides);
                }
            }
            cidr_overrides.sort_by_key(|a| std::cmp::Reverse(a.0.prefix_len()));
        }
        CachedAsnDb {
            mtime_ns: 0,
            asn_overrides,
            cidr_overrides,
        }
    })
}

/// Classify a miner's effective ASN tier and return `(effective_asn_tier, verification_source)`.
pub fn classify_miner_asn_tier(
    observed_ip: Option<&str>,
    claimed_asn: Option<&str>,
    claimed_tier: &str,
    asn_db_path: Option<&str>,
) -> (String, String) {
    let pub_ip = parse_public_ip(observed_ip);
    let norm_asn = normalize_asn(claimed_asn);
    let db = load_asn_override_db(asn_db_path);
    let bundled = load_bundled_datacenter_db();

    let db_ip_tier = db
        .as_ref()
        .and_then(|d| pub_ip.and_then(|ip| match_cidr_tier(ip, &d.cidr_overrides)));
    let db_asn_tier = db.as_ref().and_then(|d| {
        norm_asn
            .as_deref()
            .and_then(|asn| d.asn_overrides.get(asn).map(String::as_str))
    });

    if db_ip_tier == Some("datacenter") {
        return ("datacenter".to_string(), "asn_db_ip_datacenter".to_string());
    }

    let explicit_asn_dc = db_asn_tier == Some("datacenter")
        || norm_asn
            .as_deref()
            .is_some_and(|asn| datacenter_provider_for_asn(asn).is_some());
    let bundled_asn_dc = db_asn_tier.is_none()
        && norm_asn
            .as_deref()
            .is_some_and(|asn| bundled.asn_overrides.get(asn).map(String::as_str) == Some("datacenter"));
    let claimed_is_datacenter = explicit_asn_dc || bundled_asn_dc;

    if let Some(ip_tier) = db_ip_tier {
        if claimed_is_datacenter {
            return (
                "datacenter".to_string(),
                "datacenter_asn_override".to_string(),
            );
        }
        return (ip_tier.to_string(), "asn_db_ip_verified".to_string());
    }

    if let Some(ip) = pub_ip {
        if datacenter_cidrs().iter().any(|(net, _)| net.contains(&ip))
            || match_cidr_tier(ip, &bundled.cidr_overrides) == Some("datacenter")
        {
            return ("datacenter".to_string(), "ip_cidr_override".to_string());
        }
    }

    if claimed_is_datacenter {
        return (
            "datacenter".to_string(),
            "datacenter_asn_override".to_string(),
        );
    }

    (
        claimed_tier.to_string(),
        "miner_claimed_unverified".to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reward::effective_tier_multiplier;

    #[test]
    fn test_wave3a_expanded_apac_latam_kamatera_and_ipv6_datacenter_cidrs() {
        let datacenter_ips = [
            // AWS APAC/LATAM (Jakarta, Singapore, Sao Paulo)
            "18.136.10.5",
            "13.212.10.5",
            "108.136.10.5",
            "18.228.10.5",
            // Kamatera (AS36007)
            "185.174.136.5",
            "194.156.100.5",
            // IPv6 VPS ranges
            "2001:41d0:1::1",
            "2604:a880:1::1",
            "2400:6180:1::1",
            "2001:19f0:1::1",
            "2600:3c00:1::1",
            "2603:c020:1::1",
            "2a02:c207:1::1",
            "2001:bc8:1::1",
        ];
        for ip in datacenter_ips {
            let (tier, src) =
                classify_miner_asn_tier(Some(ip), Some("AS7713"), "residential", None);
            assert_eq!(tier, "datacenter", "ip={ip} must classify as datacenter");
            assert_eq!(src, "ip_cidr_override", "ip={ip} source mismatch");
            assert_eq!(
                effective_tier_multiplier(&tier, src != "miner_claimed_unverified"),
                0.25,
                "ip={ip} must receive 0.25x datacenter multiplier"
            );
        }
    }

    #[test]
    fn test_bundled_datacenter_asns_json_scores_datacenter() {
        // AS7224 (Amazon legacy) is in subnet/data/datacenter_asns.json, not hardcoded match arms.
        let (tier, src) =
            classify_miner_asn_tier(None, Some("AS7224"), "residential", None);
        assert_eq!(tier, "datacenter");
        assert_eq!(src, "datacenter_asn_override");
        assert_eq!(
            effective_tier_multiplier(&tier, src != "miner_claimed_unverified"),
            0.25
        );
    }
}
