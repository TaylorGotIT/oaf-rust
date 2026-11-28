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
        if is_internal_ip(dst_ip) {
            return;
        }
        // Infrastructure protocols are already "known" (DHCP, DNS, NTP, ...).
        if is_infra_port(dport) {
            return;
        }
        // Keep flows with an SNI/Host, or a service (privileged) port.
        let host = host.map(str::trim).filter(|h| !h.is_empty());
        if host.is_none() && dport > 1024 {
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

/// Whether `ip` is private/loopback/link-local (i.e. LAN or this host).
fn is_internal_ip(ip: &str) -> bool {
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        return v4.is_private()
            || v4.is_loopback()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_broadcast();
    }
    if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
        let first = v6.segments()[0];
        return v6.is_loopback()
            || v6.is_unspecified()
            || (first & 0xfe00) == 0xfc00 // fc00::/7 unique-local
            || (first & 0xffc0) == 0xfe80; // fe80::/10 link-local
    }
    false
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
        c.add("tcp", 443, "192.168.1.5", Some("lan.local"), 5, 15); // LAN -> filtered
        c.add("udp", 67, "255.255.255.255", None, 5, 16); // DHCP -> filtered

        let r = c.take(&db).expect("report");
        assert_eq!(r.flows.len(), 2);
        assert!(r.flows.iter().all(|f| f.dport != 50000 && f.dport != 53));
        assert!(r.flows.iter().any(|f| f.dport == 22));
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
