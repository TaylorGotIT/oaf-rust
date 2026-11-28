// SPDX-License-Identifier: MIT
//! Auto-report unidentified flows to the signature server, feeding the
//! reviewer's candidate queue (`POST /v1/report`).

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use oaf_core::client::{self, TlsOptions};
use oaf_core::config::Config;
use oaf_core::feature::db::FeatureDb;
use oaf_core::report::{build_report, Report, UnknownFlow};

/// Aggregates unidentified flows into a reportable form.
#[derive(Default)]
pub struct UnknownCollector {
    // (proto, dport, host) -> (count, bytes, first_seen, last_seen)
    map: BTreeMap<(String, u16, Option<String>), (u64, u64, u64, u64)>,
}

impl UnknownCollector {
    pub fn new() -> Self {
        UnknownCollector::default()
    }

    /// Record one unidentified flow. `dst_ip` is the flow destination: a
    /// private/loopback/link-local destination means LAN traffic or the
    /// inbound response direction, neither of which belongs in review.
    pub fn add(
        &mut self,
        proto: &str,
        dport: u16,
        dst_ip: &str,
        host: Option<&str>,
        bytes: u64,
        now: u64,
    ) {
        // Loopback / link-local / broadcast are never application traffic.
        if is_local_ip(dst_ip) {
            return;
        }
        // Infrastructure protocols are already "known" (DHCP, DNS, NTP, ...).
        if is_infra_port(dport) {
            return;
        }
        // Without a host, an ephemeral destination port is the inbound response
        // direction (a client port), not an app. Intranet apps on real service
        // ports (e.g. 192.168.1.10:445) are kept.
        let host = host.map(str::trim).filter(|h| !h.is_empty());
        if host.is_none() && is_ephemeral(dport) {
            return;
        }
        let key = (
            proto.to_string(),
            dport,
            host.map(|h| h.to_ascii_lowercase()),
        );
        let e = self.map.entry(key).or_insert((0, 0, now, now));
        e.0 += 1;
        e.1 += bytes;
        e.3 = now;
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Drain the buffer into a `Report` (None when nothing was collected).
    pub fn take(&mut self, db: &FeatureDb) -> Option<Report> {
        if self.map.is_empty() {
            return None;
        }
        let flows = std::mem::take(&mut self.map)
            .into_iter()
            .map(
                |((proto, dport, host), (count, bytes, first, last))| UnknownFlow {
                    proto,
                    dport,
                    host,
                    uri_prefix: None,
                    payload_fingerprint: None,
                    count,
                    bytes,
                    first_seen: first,
                    last_seen: last,
                },
            )
            .collect();
        Some(build_report(db, flows))
    }
}

/// Loopback / link-local / unspecified / broadcast: never an app.
fn is_local_ip(ip: &str) -> bool {
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        return v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast();
    }
    if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
        let first = v6.segments()[0];
        return v6.is_loopback() || v6.is_unspecified() || (first & 0xffc0) == 0xfe80;
    }
    false
}

/// Client-side ephemeral port range (Linux default 32768-60999, widened to
/// the IANA 49152-65535 upper bound).
fn is_ephemeral(dport: u16) -> bool {
    dport >= 32768
}

/// Well-known infrastructure ports that are not "apps" to review.
fn is_infra_port(dport: u16) -> bool {
    matches!(
        dport,
        53 | 67 | 68 | 123 | 137 | 138 | 139 | 161 | 162 | 546 | 547 | 1900 | 5353 | 5355
    )
}

/// POST a report to `{server.url}/v1/report` (no-op when no server is set).
pub fn push(cfg: &Config, report: &Report) -> Result<()> {
    let base = cfg.server.url.trim_end_matches('/');
    if base.is_empty() {
        return Ok(());
    }
    let body = serde_json::to_vec(report).context("serialize report")?;
    client::request(
        &TlsOptions::default(),
        "POST",
        &format!("{base}/v1/report"),
        &body,
        &[("Content-Type", "application/json")],
    )
    .context("POST /v1/report failed")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oaf_core::feature::db::FeatureDb;

    #[test]
    fn collector_drains_into_report() {
        let db = FeatureDb::parse("version 1\napp 1001 1 Chat tcp:443:x.com:*:*\n").unwrap();
        let mut c = UnknownCollector::new();
        assert!(c.take(&db).is_none());

        c.add("tcp", 443, "93.184.216.34", Some("EXAMPLE.com"), 100, 10);
        c.add("tcp", 443, "93.184.216.34", Some("example.com"), 200, 12);
        c.add("tcp", 22, "93.184.216.34", None, 50, 11);
        c.add("tcp", 50000, "93.184.216.34", None, 99, 13); // ephemeral -> filtered
        c.add("udp", 53, "8.8.8.8", None, 7, 14); // DNS -> filtered
        c.add("tcp", 445, "192.168.1.5", None, 5, 15); // intranet app -> kept
        c.add("udp", 67, "255.255.255.255", None, 5, 16); // DHCP -> filtered
        c.add("tcp", 443, "127.0.0.1", Some("loop.local"), 5, 17); // loopback -> filtered
        c.add("udp", 5353, "224.0.0.251", None, 5, 18); // mDNS -> filtered

        let r = c.take(&db).expect("report");
        assert_eq!(r.flows.len(), 3); // 443 example.com, tcp 22, intranet 445
        assert!(r.flows.iter().any(|f| f.dport == 22));
        assert!(r.flows.iter().any(|f| f.dport == 445)); // intranet app kept
        assert!(r
            .flows
            .iter()
            .all(|f| !matches!(f.dport, 50000 | 53 | 67 | 5353)));
        let web = r
            .flows
            .iter()
            .find(|f| f.host.as_deref() == Some("example.com"))
            .unwrap();
        assert_eq!(web.count, 2);
        assert_eq!(web.bytes, 300);
        assert!(c.is_empty());
    }
}
