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

use crate::dns::{parse_dns, DnsCache};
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

/// Grouping key: (proto, dport, host). URI prefix and payload fingerprint are
/// recorded as samples of the first packet, not part of the key.
type FlowKey = (String, u16, Option<String>);

/// Read a pcap file and aggregate its unidentified flows.
pub fn extract_unknown(path: &Path, db: &FeatureDb) -> Result<Vec<UnknownFlow>> {
    let bytes = fs::read(path)?;
    extract_unknown_bytes(&bytes, db)
}

/// Aggregate unidentified flows from in-memory pcap bytes.
pub fn extract_unknown_bytes(bytes: &[u8], db: &FeatureDb) -> Result<Vec<UnknownFlow>> {
    // Accept pcapng as well (dev/test builds) by normalising to classic pcap.
    let bytes = crate::pcap::normalize(bytes)?;
    let bytes = bytes.as_ref();
    // Pass 1: learn IP → domain from DNS answers so host-less flows (QUIC,
    // ECH, bare-IP connections) can still be attributed to a domain.
    let dns = collect_dns(bytes)?;

    let mut reader = PcapReader::parse(bytes)?;
    // Reassemble split ClientHellos so large browser handshakes yield an SNI.
    let mut streams = crate::stream::StreamCache::new();
    // Remember the domain seen per destination IP for host-less flows.
    let mut ipmap = crate::ipmap::IpDomainCache::new();
    // Key: (proto, dport, host, uri_prefix, fingerprint)
    let mut map: BTreeMap<FlowKey, Agg> = BTreeMap::new();

    while let Some(rec) = reader.next_record()? {
        let Some(pkt) = reader.parse_frame(rec.frame)? else {
            continue;
        };
        // Skip DNS and other infrastructure / LAN-discovery / multicast
        // traffic: these are not application review candidates.
        if pkt.src_port == 53
            || crate::filter::is_local_ip(&pkt.dst_ip)
            || crate::filter::is_infra_port(pkt.dst_port)
        {
            continue;
        }
        // The reassembled SNI (or single-packet host) is authoritative; learn
        // it per destination IP, then fall back to it for host-less flows.
        let sni = streams.feed(&pkt, rec.ts_sec).or_else(|| pkt.host.clone());
        if let Some(s) = &sni {
            ipmap.observe(&pkt.dst_ip, s, rec.ts_sec);
        }
        let host = sni
            .or_else(|| ipmap.lookup(&pkt.dst_ip, rec.ts_sec).map(str::to_string))
            .or_else(|| dns.lookup(&pkt.dst_ip, rec.ts_sec).map(|s| s.to_string()));
        // A host-less flow on an ephemeral port is the inbound response side.
        if host.is_none() && crate::filter::is_ephemeral(pkt.dst_port) {
            continue;
        }

        let ctx = MatchContext {
            protocol: pkt.protocol,
            dest_port: Some(pkt.dst_port),
            payload: &pkt.payload,
            host: host.as_deref(),
            uri: pkt.uri.as_deref(),
        };
        if db.match_app(&ctx).is_some() {
            continue; // identified — not report-worthy
        }

        let proto = pkt.protocol.to_string();
        let host = host
            .as_deref()
            .map(normalize_host)
            .filter(|h| !h.is_empty());
        // Group per flow endpoint (proto/port/host); URI and fingerprint are
        // sampled from the first packet of each group.
        let key = (proto.clone(), pkt.dst_port, host.clone());
        let entry = map.entry(key).or_insert_with(|| Agg {
            proto,
            dport: pkt.dst_port,
            host,
            uri: pkt.uri.as_deref().map(uri_prefix),
            fp: payload_fingerprint(&pkt.payload),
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

/// First pass: collect DNS A/AAAA answers into a TTL-bounded IP→domain cache.
fn collect_dns(bytes: &[u8]) -> Result<DnsCache> {
    let mut cache = DnsCache::new();
    let mut reader = PcapReader::parse(bytes)?;
    while let Some(rec) = reader.next_record()? {
        let Some(pkt) = reader.parse_frame(rec.frame)? else {
            continue;
        };
        if pkt.dst_port != 53 && pkt.src_port != 53 {
            continue;
        }
        if let Some(msg) = parse_dns(&pkt.payload) {
            for ip in &msg.ips {
                cache.insert(ip, &msg.qname, msg.ttl, rec.ts_sec);
            }
        }
    }
    Ok(cache)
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

    /// A DNS response for `ip111.cn -> 104.21.0.1`.
    fn dns_response() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x12, 0x34, 0x81, 0x80]);
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        b.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        b.extend_from_slice(&[0x05]);
        b.extend_from_slice(b"ip111");
        b.extend_from_slice(&[0x02]);
        b.extend_from_slice(b"cn");
        b.extend_from_slice(&[0x00]);
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        b.extend_from_slice(&[0xc0, 0x0c]);
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        b.extend_from_slice(&[0x00, 0x00, 0x01, 0x2c]);
        b.extend_from_slice(&[0x00, 0x04]);
        b.extend_from_slice(&[104, 21, 0, 1]);
        b
    }

    fn udp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        f.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        f.extend_from_slice(&[0x08, 0x00]);
        let total = 20 + 8 + payload.len();
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        f.extend_from_slice(&ip);
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&sport.to_be_bytes());
        udp[2..4].copy_from_slice(&dport.to_be_bytes());
        udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        f.extend_from_slice(&udp);
        f.extend_from_slice(payload);
        f
    }

    fn build_pcap(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4]);
        out.extend_from_slice(&[0x00, 0x02, 0x00, 0x04]);
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&[0x00, 0x00, 0xff, 0xff]);
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        for (i, f) in frames.iter().enumerate() {
            out.extend_from_slice(&(i as u32).to_be_bytes());
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&(f.len() as u32).to_be_bytes());
            out.extend_from_slice(&(f.len() as u32).to_be_bytes());
            out.extend_from_slice(f);
        }
        out
    }

    #[test]
    fn dns_fills_host_for_host_less_flow() {
        // DNS answer (ip111.cn -> 104.21.0.1) then a host-less UDP/443 flow.
        let f1 = udp_frame([8, 8, 8, 8], [192, 168, 1, 10], 53, 53535, &dns_response());
        let f2 = udp_frame([192, 168, 1, 10], [104, 21, 0, 1], 50000, 443, &[0xab; 20]);
        let pcap = build_pcap(&[f1, f2]);
        let db = FeatureDb::default();
        let flows = extract_unknown_bytes(&pcap, &db).expect("extract");
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].proto, "udp");
        assert_eq!(flows[0].dport, 443);
        assert_eq!(flows[0].host.as_deref(), Some("ip111.cn"));
    }
}
