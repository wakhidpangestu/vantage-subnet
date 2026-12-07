//! PBQC-inspired relativistic round-trip time (RTT) bounding for geographic
//! location verification (`c_fiber = 200 km/ms`, meander factor `1.35`).

use serde::{Deserialize, Serialize};

pub const C_FIBER_KM_PER_MS: f64 = 200.0;
pub const FIBER_MEANDER_FACTOR: f64 = 1.35;
pub const RESIDENTIAL_JITTER_BUDGET_MS: f64 = 45.0;
pub const SUPERLUMINAL_TOLERANCE: f64 = 0.95;

const EARTH_RADIUS_KM: f64 = 6371.0;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AnchorCoord {
    pub anchor_id: String,
    pub region: String,
    pub lat: f64,
    pub lon: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegionCentroid {
    pub region: String,
    pub centroid_lat: f64,
    pub centroid_lon: f64,
    pub radius_km: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RttAttestation {
    pub anchor_id: String,
    pub miner_uid: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotkey: Option<String>,
    pub nonce: String,
    pub observed_rtt_ms: f64,
    pub measured_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GeoRttVerdict {
    pub passed: bool,
    pub min_physical_rtt_ms: f64,
    pub max_regional_rtt_ms: f64,
    pub implied_max_radius_km: f64,
    pub relay_suspected: bool,
    pub confidence: f64,
    pub reason: String,
}

/// Built-in canonical anchor coordinates and regional centroids.
const KNOWN_REGIONS: &[(&str, &str, f64, f64, f64)] = &[
    ("anchor-apac-id", "APAC-ID", -6.21, 106.85, 350.0),
    ("anchor-apac-sg", "APAC-SG", 1.35, 103.82, 150.0),
    ("anchor-apac-vn", "APAC-VN", 10.82, 106.63, 350.0),
    ("anchor-eu-de", "EU-DE", 50.11, 8.68, 400.0),
    ("anchor-eu-gb", "EU-GB", 51.51, -0.13, 250.0),
    ("anchor-us-dc", "US-DC", 38.90, -77.04, 400.0),
    ("anchor-us-east", "US-EAST", 39.04, -77.49, 450.0),
    ("anchor-latam-br", "LATAM-BR", -23.55, -46.63, 500.0),
];

/// Look up a built-in witness anchor by `anchor_id` or `region` code (case-insensitive).
pub fn lookup_anchor_coord(anchor_or_region: &str) -> Option<AnchorCoord> {
    let key = anchor_or_region.trim();
    KNOWN_REGIONS.iter().find_map(|&(aid, reg, lat, lon, _)| {
        if key.eq_ignore_ascii_case(aid) || key.eq_ignore_ascii_case(reg) {
            Some(AnchorCoord {
                anchor_id: aid.to_string(),
                region: reg.to_string(),
                lat,
                lon,
            })
        } else {
            None
        }
    })
}

/// Look up a built-in regional centroid and bounding radius by region code.
pub fn lookup_region_centroid(region: &str) -> Option<RegionCentroid> {
    let key = region.trim();
    KNOWN_REGIONS.iter().find_map(|&(_, reg, lat, lon, rad)| {
        if key.eq_ignore_ascii_case(reg) {
            Some(RegionCentroid {
                region: reg.to_string(),
                centroid_lat: lat,
                centroid_lon: lon,
                radius_km: rad,
            })
        } else {
            None
        }
    })
}

/// Great-circle distance in kilometers via Haversine formula.
pub fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let (lat1_r, lon1_r) = (lat1.to_radians(), lon1.to_radians());
    let (lat2_r, lon2_r) = (lat2.to_radians(), lon2.to_radians());
    let dlat = lat2_r - lat1_r;
    let dlon = lon2_r - lon1_r;
    let a = (dlat / 2.0).sin().powi(2) + lat1_r.cos() * lat2_r.cos() * (dlon / 2.0).sin().powi(2);
    let c = 2.0 * a.clamp(0.0, 1.0).sqrt().asin();
    EARTH_RADIUS_KM * c
}

fn macro_region(region: &str) -> &str {
    let trimmed = region.trim();
    trimmed.split('-').next().unwrap_or(trimmed)
}

/// Return true when `KNOWN_REGIONS` contains an anchor sharing the same macro-region as `region`.
pub fn has_anchor_for_macro_region(region: &str) -> bool {
    let target_macro = macro_region(region);
    !target_macro.is_empty()
        && KNOWN_REGIONS
            .iter()
            .any(|&(_, reg, _, _, _)| macro_region(reg).eq_ignore_ascii_case(target_macro))
}

fn round_3(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    let r = (val * 1000.0).round() / 1000.0;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

/// Evaluate whether an observed RTT between `anchor` and `claimed` region satisfies
/// fiber speed-of-light lower bounds and regional light-cone upper ceilings.
pub fn evaluate_relativistic_rtt(
    anchor: &AnchorCoord,
    claimed: &RegionCentroid,
    observed_rtt_ms: f64,
) -> GeoRttVerdict {
    if !observed_rtt_ms.is_finite()
        || observed_rtt_ms < 0.0
        || !anchor.lat.is_finite()
        || !anchor.lon.is_finite()
        || !claimed.centroid_lat.is_finite()
        || !claimed.centroid_lon.is_finite()
        || !claimed.radius_km.is_finite()
        || claimed.radius_km < 0.0
    {
        return GeoRttVerdict {
            passed: false,
            min_physical_rtt_ms: 0.0,
            max_regional_rtt_ms: 0.0,
            implied_max_radius_km: 0.0,
            relay_suspected: false,
            confidence: 0.0,
            reason: "invalid_rtt_measurement".to_string(),
        };
    }

    let d_km = haversine_km(
        anchor.lat,
        anchor.lon,
        claimed.centroid_lat,
        claimed.centroid_lon,
    );
    let min_physical_rtt_ms =
        round_3((2.0 * (d_km - claimed.radius_km).max(0.0)) / C_FIBER_KM_PER_MS);
    let max_regional_rtt_ms = round_3(
        (2.0 * (d_km + claimed.radius_km) * FIBER_MEANDER_FACTOR) / C_FIBER_KM_PER_MS
            + RESIDENTIAL_JITTER_BUDGET_MS,
    );
    let implied_max_radius_km = round_3((observed_rtt_ms * C_FIBER_KM_PER_MS) / 2.0);

    if observed_rtt_ms < min_physical_rtt_ms * SUPERLUMINAL_TOLERANCE {
        return GeoRttVerdict {
            passed: false,
            min_physical_rtt_ms,
            max_regional_rtt_ms,
            implied_max_radius_km,
            relay_suspected: false,
            confidence: 0.0,
            reason: "superluminal_rtt_violation".to_string(),
        };
    }

    let same_macro =
        macro_region(&anchor.region).eq_ignore_ascii_case(macro_region(&claimed.region));
    if (same_macro || d_km <= 3500.0) && observed_rtt_ms > max_regional_rtt_ms {
        return GeoRttVerdict {
            passed: false,
            min_physical_rtt_ms,
            max_regional_rtt_ms,
            implied_max_radius_km,
            relay_suspected: true,
            confidence: 0.40,
            reason: "cross_continent_relay_suspected".to_string(),
        };
    }

    if !same_macro && d_km > 3500.0 {
        if observed_rtt_ms > max_regional_rtt_ms {
            return GeoRttVerdict {
                passed: false,
                min_physical_rtt_ms,
                max_regional_rtt_ms,
                implied_max_radius_km,
                relay_suspected: true,
                confidence: 0.40,
                reason: "cross_continent_relay_suspected".to_string(),
            };
        }
        if has_anchor_for_macro_region(&claimed.region) {
            return GeoRttVerdict {
                passed: false,
                min_physical_rtt_ms,
                max_regional_rtt_ms,
                implied_max_radius_km,
                relay_suspected: true,
                confidence: 0.25,
                reason: "cross_macro_anchor_insufficient_for_region_proof".to_string(),
            };
        }
    }

    GeoRttVerdict {
        passed: true,
        min_physical_rtt_ms,
        max_regional_rtt_ms,
        implied_max_radius_km,
        relay_suspected: false,
        confidence: 1.0,
        reason: "rtt_within_light_cone".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_relativistic_rtt_honest_superluminal_and_relay_vectors() {
        let sg_anchor = lookup_anchor_coord("APAC-SG").expect("APAC-SG anchor");
        let id_region = lookup_region_centroid("APAC-ID").expect("APAC-ID centroid");
        let eu_region = lookup_region_centroid("EU-DE").expect("EU-DE centroid");

        // 1. Honest APAC-ID measured from APAC-SG at 24.0 ms
        let honest = evaluate_relativistic_rtt(&sg_anchor, &id_region, 24.0);
        assert!(honest.passed);
        assert!(!honest.relay_suspected);
        assert_eq!(honest.confidence, 1.0);

        // 2. Superluminal EU-DE measured from APAC-SG at 18.0 ms
        let superluminal = evaluate_relativistic_rtt(&sg_anchor, &eu_region, 18.0);
        assert!(!superluminal.passed);
        assert_eq!(superluminal.confidence, 0.0);
        assert_eq!(superluminal.reason, "superluminal_rtt_violation");

        // 3. Proxy relay APAC-ID measured from APAC-SG at 215.0 ms
        let relay = evaluate_relativistic_rtt(&sg_anchor, &id_region, 215.0);
        assert!(!relay.passed);
        assert!(relay.relay_suspected);
        assert_eq!(relay.confidence, 0.40);
        assert_eq!(relay.reason, "cross_continent_relay_suspected");

        // 4. Invalid bounds (negative / NaN)
        let neg = evaluate_relativistic_rtt(&sg_anchor, &id_region, -5.0);
        assert!(!neg.passed);
        assert_eq!(neg.confidence, 0.0);
        assert_eq!(neg.reason, "invalid_rtt_measurement");

        let nan_v = evaluate_relativistic_rtt(&sg_anchor, &id_region, f64::NAN);
        assert!(!nan_v.passed);
        assert_eq!(nan_v.confidence, 0.0);

        // 5. Cross-macro bypass: US-DC anchor + artificial delay claiming APAC-ID fails closed
        let us_anchor = lookup_anchor_coord("US-DC").expect("US-DC anchor");
        let cross_macro = evaluate_relativistic_rtt(&us_anchor, &id_region, 165.0);
        assert!(!cross_macro.passed);
        assert!(cross_macro.relay_suspected);
        assert_eq!(cross_macro.confidence, 0.25);
        assert_eq!(
            cross_macro.reason,
            "cross_macro_anchor_insufficient_for_region_proof"
        );

        // 6. Newly added GTM regions APAC-VN and EU-GB resolve cleanly
        assert!(lookup_anchor_coord("APAC-VN").is_some());
        assert!(lookup_region_centroid("APAC-VN").is_some());
        assert!(lookup_anchor_coord("EU-GB").is_some());
        assert!(lookup_region_centroid("EU-GB").is_some());
        assert!(has_anchor_for_macro_region("APAC-ID"));
        assert!(!has_anchor_for_macro_region("AF-ZA"));
    }
}
