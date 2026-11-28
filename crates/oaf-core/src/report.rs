// SPDX-License-Identifier: MIT
//! Unidentified-flow reporting — the client half of the signature feedback loop.
//!
//! `extract_unknown` reads a pcap, classifies every packet with the current
//! feature database, and aggregates the flows that *did not match* into
//! signature-like features (host / uri prefix / payload fingerprint). The
//! resulting [`Report`] is the JSON payload a terminal would upload to the
//! central signature-maintenance server (P1+).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::feature::db::FeatureDb;
use crate::hash::{hex, sha256};
use crate::matcher::MatchContext;
use crate::pcap::PcapReader;
use crate::Result;

/// Schema version of the report payload.
pub const REPORT_SCHEMA: u32 = 1;

/// How many leading payload bytes feed the fingerprint.
pub const PAYLOAD_FINGERPRINT_BYTES: usize = 64;

/// One aggregated, unidentified flow feature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnknownFlow {
    pub proto: String,
    pub dport: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_fingerprint: Option<String>,
    pub count: u64,
    pub bytes: u64,
    pub first_seen: u64,
    pub last_seen: u64,
}

/// The report uploaded by a terminal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Report {
    pub schema: u32,
    pub generated_at: u64,
    pub db_version: String,
    pub app_count: usize,
    pub flows: Vec<UnknownFlow>,
}

struct Agg {
    proto: String,
    dport: u16,
    host: Option<String>,
    uri: Option<String>,
    fp: Option<String>,
    count: u64,
    bytes: u64,
    first: u64,
    last: u64,
}

/// Grouping key: (proto, dport, host, uri_prefix, fingerprint).
type FlowKey = (String, u16, Option<String>, Option<String>, Option<String>);

/// Read a pcap file and aggregate its unidentified flows.
pub fn extract_unknown(path: &Path, db: &FeatureDb) -> Result<Vec<UnknownFlow>> {
    let bytes = fs::read(path)?;
    extract_unknown_bytes(&bytes, db)
}

/// Aggregate unidentified flows from in-memory pcap bytes.
pub fn extract_unknown_bytes(bytes: &[u8], db: &FeatureDb) -> Result<Vec<UnknownFlow>> {
    let mut reader = PcapReader::parse(bytes)?;
    // Key: (proto, dport, host, uri_prefix, fingerprint)
    let mut map: BTreeMap<FlowKey, Agg> = BTreeMap::new();

    while let Some(rec) = reader.next_record()? {
        let Some(pkt) = reader.parse_frame(rec.frame)? else {
            continue;
        };
        let ctx = MatchContext {
            protocol: pkt.protocol,
            dest_port: Some(pkt.dst_port),
            payload: &pkt.payload,
            host: pkt.host.as_deref(),
            uri: pkt.uri.as_deref(),
        };
        if db.match_app(&ctx).is_some() {
            continue; // identified — not report-worthy
        }

        let proto = pkt.protocol.to_string();
        let host = pkt.host.as_deref().map(normalize_host);
        let uri = pkt.uri.as_deref().map(uri_prefix);
        let fp = payload_fingerprint(&pkt.payload);
        let key = (
            proto.clone(),
            pkt.dst_port,
            host.clone(),
            uri.clone(),
            fp.clone(),
        );
        let entry = map.entry(key).or_insert_with(|| Agg {
            proto,
            dport: pkt.dst_port,
            host,
            uri,
            fp,
            count: 0,
            bytes: 0,
            first: rec.ts_sec,
            last: rec.ts_sec,
        });
        entry.count += 1;
        entry.bytes += pkt.payload.len() as u64;
        entry.first = entry.first.min(rec.ts_sec);
        entry.last = entry.last.max(rec.ts_sec);
    }

    let mut flows: Vec<UnknownFlow> = map
        .into_values()
        .map(|a| UnknownFlow {
            proto: a.proto,
            dport: a.dport,
            host: a.host,
            uri_prefix: a.uri,
            payload_fingerprint: a.fp,
            count: a.count,
            bytes: a.bytes,
            first_seen: a.first,
            last_seen: a.last,
        })
        .collect();
    flows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.dport.cmp(&b.dport)));
    Ok(flows)
}

/// Build a [`Report`] value from aggregated flows.
pub fn build_report(db: &FeatureDb, flows: Vec<UnknownFlow>) -> Report {
    Report {
        schema: REPORT_SCHEMA,
        generated_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        db_version: db.version.clone(),
        app_count: db.app_count(),
        flows,
    }
}

/// Normalize a host: lower-case, trim, strip a trailing `:port`.
fn normalize_host(host: &str) -> String {
    let host = host.trim().to_ascii_lowercase();
    match host.rsplit_once(':') {
        // Keep IPv6-ish / bracketed hosts untouched; only strip a numeric port.
        Some((h, p)) if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => host,
    }
}

/// Keep only the path portion of a URI (drop query/fragment), capped in length.
fn uri_prefix(uri: &str) -> String {
    let path = uri.split(['?', '#']).next().unwrap_or(uri).trim();
    let path = if path.is_empty() { "/" } else { path };
    path.chars().take(128).collect()
}

/// Fingerprint the first bytes of a payload. TLS ClientHellos carry a random
/// nonce so they are not fingerprinted (the SNI already identifies them).
fn payload_fingerprint(payload: &[u8]) -> Option<String> {
    if payload.is_empty() || payload.first() == Some(&0x16) {
        return None;
    }
    let n = payload.len().min(PAYLOAD_FINGERPRINT_BYTES);
    Some(hex(&sha256(&payload[..n])))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a one-packet pcap: Ethernet + IPv4 + TCP + HTTP request to
    /// `example.com:443`.
    fn build_http_pcap() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4]);
        out.extend_from_slice(&[0x00, 0x02, 0x00, 0x04]);
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&[0x00, 0x00, 0xff, 0xff]);
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);

        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        frame.extend_from_slice(&[0x08, 0x00]);
        let payload = b"GET /api/login?token=secret HTTP/1.1\r\nHost: Example.COM\r\n\r\n";
        let total_len = 20 + 20 + payload.len();
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&(total_len as u16).to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.push(64);
        frame.push(6);
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&[10, 0, 0, 1]);
        frame.extend_from_slice(&[93, 184, 216, 34]);
        frame.extend_from_slice(&50000u16.to_be_bytes());
        frame.extend_from_slice(&443u16.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.push(0x50);
        frame.push(0x18);
        frame.extend_from_slice(&65535u16.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(payload);

        out.extend_from_slice(&[0; 4]); // ts_sec
        out.extend_from_slice(&[0; 4]); // ts_usec
        out.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        out.extend_from_slice(&frame);
        out
    }

    #[test]
    fn reports_unknown_flow_with_normalized_features() {
        let db = FeatureDb::default(); // empty DB -> everything is unknown
        let flows = extract_unknown_bytes(&build_http_pcap(), &db).expect("extract");
        assert_eq!(flows.len(), 1);
        let f = &flows[0];
        assert_eq!(f.proto, "tcp");
        assert_eq!(f.dport, 443);
        assert_eq!(f.host.as_deref(), Some("example.com"));
        assert_eq!(f.uri_prefix.as_deref(), Some("/api/login"));
        assert_eq!(f.count, 1);
        assert!(f.payload_fingerprint.is_some());
    }

    #[test]
    fn known_flow_is_not_reported() {
        let db = FeatureDb::parse("version 1\napp 1001 1 Facebook tcp:443:example.com:*:*\n")
            .expect("db");
        let flows = extract_unknown_bytes(&build_http_pcap(), &db).expect("extract");
        assert!(flows.is_empty());
    }

    #[test]
    fn uri_prefix_strips_query_and_fragment() {
        assert_eq!(uri_prefix("/a/b?x=1#frag"), "/a/b");
        assert_eq!(uri_prefix(""), "/");
    }
}
